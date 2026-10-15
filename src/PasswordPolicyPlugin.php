<?php

namespace Datalogix\GuardianPasswordPolicy;

use BackedEnum;
use Closure;
use Datalogix\Guardian\Enums\Framework;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Response\Redirector;
use Datalogix\Guardian\Support\UserAttributes;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordPolicyException;
use Datalogix\GuardianPasswordPolicy\Features\PasswordChangeFeature;
use Datalogix\GuardianPasswordPolicy\Framework\Inertia\Controllers\ChangePasswordController;
use Datalogix\GuardianPasswordPolicy\Framework\Livewire\Pages\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Http\Middleware\RedirectIfPasswordChangeRequired;
use Datalogix\GuardianPasswordPolicy\Rules\NotCompromised;
use Datalogix\GuardianPasswordPolicy\Support\Auth\CompromisedPasswords;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPluginKit\AbstractPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Session;

/**
 * What a password must be, for a fortress: one instance each, made with `PasswordPolicyPlugin::make(...)`.
 * A user signed in with a filled password change column, or one `requireWhen` returns true for, is sent
 * to the page until the password is changed. `column: false` relies on `requireWhen` alone. `history`
 * refuses that many previous passwords. `requireWhenCompromised` requires it on signing in with a password
 * found in data breaches (Have I Been Pwned, which only gets the start of its hash): it needs the column.
 */
class PasswordPolicyPlugin extends AbstractPlugin
{
    protected Fortress $fortress;

    /**
     * @var array<string, mixed>
     */
    protected array $options;

    protected ?Closure $passwordChangeRequirementPolicy = null;

    protected bool $passwordChangeUsesColumn = true;

    protected int|false $passwordChangeHistory = false;

    protected bool $passwordChangeWhenCompromised = false;

    /**
     * Takes what `configure()` takes.
     */
    public function __construct(
        string|Closure|array|false|null $routeAction = null,
        ?string $routeSlug = null,
        ?string $routeName = null,
        string|Closure|null $response = null,
        int|false|null $maxAttempts = null,
        BackedEnum|string|null $layout = null,
        ?Closure $requireWhen = null,
        ?bool $column = null,
        int|false|null $history = null,
        ?bool $requireWhenCompromised = null,
    ) {
        $this->options = array_filter(get_defined_vars(), fn ($value) => $value !== null);
    }

    public function getId(): string
    {
        return 'password-policy';
    }

    public static function for(Fortress $fortress): static
    {
        return $fortress->getPlugin(static::class);
    }

    /**
     * Whether the fortress has the plugin, with its page on.
     */
    public static function enabledFor(Fortress $fortress): bool
    {
        return $fortress->hasPlugin(static::class) && static::for($fortress)->getPasswordChangeFeature()->hasFeature();
    }

    public function register(Fortress $fortress): void
    {
        $this->fortress = $fortress;

        Guardian::registerPages(Framework::Livewire, ['change-password' => ChangePassword::class]);
        Guardian::registerPages(Framework::Inertia, ['change-password' => ChangePasswordController::class]);

        $fortress->feature(PasswordChangeFeature::class);

        $this->configure(...$this->options);

        $migrations = dirname(__DIR__).'/database/migrations/';

        $fortress
            ->signedInRequirement(
                'password-change',
                fn (?Authenticatable $user) => $this->requiresPasswordChange($user),
                fn () => Redirector::redirect($this->passwordChangeUrl()),
                before: 'email-verification',
            )
            ->authenticatedRouteMiddleware([fn () => $this->getPasswordChangeMiddleware()])
            ->newPasswordRules(fn () => $this->shouldRequireChangeWhenCompromised() ? [new NotCompromised] : [])
            ->savingPassword(fn (Model $user, string $password, string $reason) => $this->checkHistory($user, $password, $reason))
            ->passwordVerified(fn (Model $user, string $password) => $this->requireChangeIfCompromised($user, $password))
            ->migration($migrations.'2026_01_01_000003_add_password_change_column_to_users_table.php', fn () => $this->usesPasswordChangeColumn())
            ->migration($migrations.'2026_01_01_000004_create_password_histories_table.php', fn () => $this->usesPasswordHistory());
    }

    public function validate(Fortress $fortress): void
    {
        if ($this->getPasswordChangeFeature()->hasFeature() && ! $this->usesPasswordChangeColumn() && ! $this->hasPasswordChangeRequirementPolicy()) {
            throw PasswordChangeConfigurationException::nothingRequiresIt($fortress->getId());
        }
    }

    /**
     * Only what is passed changes: calling it again keeps the rest.
     */
    public function configure(
        string|Closure|array|false|null $routeAction = null,
        ?string $routeSlug = null,
        ?string $routeName = null,
        string|Closure|null $response = null,
        int|false|null $maxAttempts = null,
        BackedEnum|string|null $layout = null,
        ?Closure $requireWhen = null,
        ?bool $column = null,
        int|false|null $history = null,
        ?bool $requireWhenCompromised = null,
    ): static {
        $this->getPasswordChangeFeature()->configure($routeAction, $routeSlug, $routeName, $response, $maxAttempts, $layout);

        $this->passwordChangeRequirementPolicy = $requireWhen ?? $this->passwordChangeRequirementPolicy;
        $this->passwordChangeUsesColumn = $column ?? $this->passwordChangeUsesColumn;
        $this->passwordChangeWhenCompromised = $requireWhenCompromised ?? $this->passwordChangeWhenCompromised;

        if ($history !== null) {
            $this->passwordChangeHistory = $history !== false && $history > 0 ? $history : false;
        }

        return $this;
    }

    public function getFortress(): Fortress
    {
        return $this->fortress;
    }

    public function getPasswordChangeFeature(): PasswordChangeFeature
    {
        return $this->fortress->getFeature(PasswordChangeFeature::class);
    }

    /**
     * Ends the sessions of an account taken over, like `Guardian::signOutEverywhere()`, and with
     * `requirePasswordChange` makes it choose a new password, told in the same alert.
     */
    public function signOutEverywhere(Model $user, bool $requirePasswordChange = false): int
    {
        if (! $requirePasswordChange) {
            return $this->fortress->signOutEverywhere($user);
        }

        // First: without the column it throws before anything was done.
        $this->requirePasswordChange($user, alert: false);

        return $this->fortress->signOutEverywhere($user, notes: ['You will choose a new password the next time you sign in.']);
    }

    /**
     * Before a new password is saved: one used recently is refused, and the previous one is kept. A reset is
     * not refused for keeping the current password otherwise. Choosing it counts as the change asked for.
     *
     * @return array<string, mixed>|null
     */
    protected function checkHistory(Model $user, string $password, string $reason): ?array
    {
        $limit = $this->getPasswordHistoryLimit();

        if ($limit !== false && $reason !== 'invitation') {
            $history = app(PasswordHistory::class);

            if (($reason === 'reset' && Hash::check($password, $user->getAuthPassword())) || $history->contains($user, $password, $limit)) {
                throw PasswordPolicyException::recentlyUsed();
            }

            $history->record($user, $user->getAuthPassword(), $limit);
        }

        return $this->clearedPasswordChangeColumn($user);
    }

    protected function requireChangeIfCompromised(Model $user, string $password): void
    {
        // Also once required: this session's page tells why.
        if (! $this->shouldRequireChangeWhenCompromised() || ! app(CompromisedPasswords::class)->isCompromised($user, $password)) {
            return;
        }

        $this->rememberPasswordChangeReason('compromised');

        if (! $this->passwordChangeColumnRequiresIt($user)) {
            $this->requirePasswordChange($user, alert: false, reason: 'compromised');
        }
    }

    public function requiresPasswordChange(?Authenticatable $user): bool
    {
        if (! $user || ! $this->getPasswordChangeFeature()->hasFeature()) {
            return false;
        }

        if ($user instanceof Model && $this->passwordChangeColumnRequiresIt($user)) {
            return true;
        }

        return $this->passwordChangeRequirementPolicy
            && ($this->passwordChangeRequirementPolicy)($user, $this->fortress) === true;
    }

    /**
     * Why this session must change the password, for its page to tell: `compromised`.
     */
    public function rememberPasswordChangeReason(string $reason): void
    {
        Session::put($this->passwordChangeReasonKey(), $reason);
    }

    public function getPasswordChangeReason(): ?string
    {
        return Session::get($this->passwordChangeReasonKey());
    }

    public function forgetPasswordChangeReason(): void
    {
        Session::forget($this->passwordChangeReasonKey());
    }

    protected function passwordChangeReasonKey(): string
    {
        return 'guardian_password_change_reason_'.$this->fortress->getGuard();
    }

    public function shouldRequireChangeWhenCompromised(): bool
    {
        return $this->passwordChangeWhenCompromised && $this->usesPasswordChangeColumn();
    }

    /**
     * `alert: false` keeps it in the activity without telling the user. `reason` is kept with it, like
     * `compromised`.
     */
    public function requirePasswordChange(Model $user, bool $alert = true, ?string $reason = null): void
    {
        // Without the page, nothing would send the user to change it, nor its column be migrated.
        if (! $this->getPasswordChangeFeature()->hasFeature()) {
            throw PasswordChangeConfigurationException::disabled($this->fortress->getId());
        }

        $column = $this->getPasswordChangeColumn()
            ?? throw PasswordChangeConfigurationException::columnDisabled($this->fortress->getId());

        $user->forceFill([$column => $this->passwordChangeColumnIsBoolean($user, $column) ? true : now()])->save();

        $details = array_filter(['reason' => $reason]);

        $this->fortress->recordAccountEvent($user, PasswordPolicyAccountEvent::PasswordChangeRequired, $details, tellUser: $alert);
    }

    /**
     * The value that marks the change as done, or null when the model has no such column.
     */
    public function clearedPasswordChangeColumn(Model $user): ?array
    {
        $column = $this->getPasswordChangeColumn();

        if ($column === null || ! array_key_exists($column, $user->getAttributes())) {
            return null;
        }

        return [$column => $this->passwordChangeColumnIsBoolean($user, $column) ? false : null];
    }

    public function usesPasswordChangeColumn(): bool
    {
        return $this->getPasswordChangeFeature()->hasFeature() && $this->passwordChangeUsesColumn;
    }

    /**
     * How many previous passwords, besides the current one, the user cannot choose again.
     */
    public function getPasswordHistoryLimit(): int|false
    {
        return $this->getPasswordChangeFeature()->hasFeature() ? $this->passwordChangeHistory : false;
    }

    public function usesPasswordHistory(): bool
    {
        return $this->getPasswordHistoryLimit() !== false;
    }

    public function hasPasswordChangeRequirementPolicy(): bool
    {
        return $this->passwordChangeRequirementPolicy !== null;
    }

    public function getPasswordChangeColumn(): ?string
    {
        if (! $this->passwordChangeUsesColumn) {
            return null;
        }

        return config('guardian-password-policy.column') ?? 'password_change_required_at';
    }

    /**
     * A timestamp or true requires it; null, false and 0 (a boolean column without a cast) do not.
     */
    public function passwordChangeColumnRequiresIt(Model $user): bool
    {
        $column = $this->getPasswordChangeColumn();

        return $column !== null && ! in_array(UserAttributes::get($user, $column), [null, false, 0, '0', ''], true);
    }

    protected function passwordChangeColumnIsBoolean(Model $user, string $column): bool
    {
        $value = $user->getAttributes()[$column] ?? null;

        return $user->hasCast($column, ['bool', 'boolean']) || is_bool($value) || is_int($value) || in_array($value, ['0', '1'], true);
    }

    public function getPasswordChangeMiddleware(): ?string
    {
        return $this->getPasswordChangeFeature()->hasFeature()
            ? RedirectIfPasswordChangeRequired::class
            : null;
    }

    public function passwordChangeUrl(): ?string
    {
        return $this->getPasswordChangeFeature()->getUrl();
    }
}
