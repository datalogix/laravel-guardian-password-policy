<?php

namespace Datalogix\GuardianPasswordPolicy;

use BackedEnum;
use Closure;
use Datalogix\Guardian\AbstractPlugin;
use Datalogix\Guardian\Enums\Framework;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Database\UserAttributes;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\Exceptions\ChangePasswordException;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\Features\ChangePasswordFeature;
use Datalogix\GuardianPasswordPolicy\Framework\Inertia\Controllers\ChangePasswordController;
use Datalogix\GuardianPasswordPolicy\Framework\Livewire\Pages\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Rules\NotCompromised;
use Datalogix\GuardianPasswordPolicy\Support\Auth\CompromisedPasswords;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordChangeTracker;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Session;

/**
 * What a password must be, for a fortress: one instance each, made with `PasswordPolicyPlugin::make(...)`.
 * A user logged in with a filled password change column, or one `requireWhen` returns true for, is sent
 * to the page until the password is changed. `column: false` relies on `requireWhen` alone. `history`
 * refuses that many previous passwords. `requireWhenCompromised` requires it on logging in with a password
 * found in data breaches (Have I Been Pwned, which only gets the start of its hash): it needs the column.
 * `compromisedFailClosed` refuses a new password that could not be checked; on logging in it is still taken
 * as safe. `passwordExpireDays` requires it on logging in with a password that many days old, kept in the
 * column.
 */
class PasswordPolicyPlugin extends AbstractPlugin
{
    protected ?Closure $passwordChangeRequirementPolicy = null;

    protected bool $passwordChangeUsesColumn = true;

    protected int|false $passwordChangeHistory = false;

    protected bool $passwordChangeWhenCompromised = false;

    protected bool $compromisedCheckFailsClosed = false;

    protected int|false $passwordExpiresAfterDays = false;

    public function getId(): string
    {
        return 'password-policy';
    }

    /**
     * While its page is on.
     */
    public function isEnabled(): bool
    {
        return $this->getChangePasswordFeature()->isEnabled();
    }

    protected function setUp(Fortress $fortress): void
    {
        Guardian::registerPages(Framework::Livewire, ['change-password' => ChangePassword::class]);
        Guardian::registerPages(Framework::Inertia, ['change-password' => ChangePasswordController::class]);

        $fortress->feature(ChangePasswordFeature::class);
        $this->getChangePasswordFeature()->configure();

        $migrations = dirname(__DIR__).'/database/migrations/';

        $fortress
            ->authenticatedRequirement(
                'password-change',
                fn (?Authenticatable $user): bool => $this->requiresPasswordChange($user),
                fn (): ?string => $this->getChangePasswordUrl(),
                before: 'email-verification',
            )
            ->newPasswordRules('password-policy', fn (): array => $this->shouldRequireChangeWhenCompromised() ? [new NotCompromised($this->compromisedCheckFailsClosed)] : [])
            ->savingPassword('password-policy', fn (Model $user, string $password, string $reason): ?array => $this->checkHistory($user, $password, $reason)) // @phpstan-ignore argument.type (the users of a fortress are authenticatable)
            ->passwordVerified('password-policy', fn (Model $user, string $password) => $this->checkOnLogin($user, $password)) // @phpstan-ignore argument.type (the users of a fortress are authenticatable)
            ->migration($migrations.'2026_01_01_000900_add_password_change_column_to_users_table.php', fn (): bool => $this->usesPasswordChangeColumn())
            ->migration($migrations.'2026_01_01_000901_create_password_histories_table.php', fn (): bool => $this->usesPasswordHistory())
            ->migration($migrations.'2026_01_01_000902_add_password_changed_at_column_to_users_table.php', fn (): bool => $this->usesPasswordExpiry());
    }

    public function validate(Fortress $fortress): void
    {
        if ($this->getChangePasswordFeature()->isEnabled() && ! $this->usesPasswordChangeColumn() && ! $this->hasPasswordChangeRequirementPolicy() && ! $this->usesPasswordExpiry()) {
            throw PasswordChangeConfigurationException::nothingRequiresIt($fortress->getId());
        }

        if ($this->passwordChangeWhenCompromised && $this->getChangePasswordFeature()->isEnabled() && ! $this->passwordChangeUsesColumn) {
            throw PasswordChangeConfigurationException::compromisedWithoutColumn($fortress->getId());
        }

        // Outside the session of the login that found it required, the change asks to confirm the password.
        if ($this->getChangePasswordFeature()->isEnabled()) {
            $fortress->ensurePasswordConfirmation('changePassword');
        }
    }

    /**
     * Only what is passed changes: calling it again keeps the rest.
     *
     * @param  string|Closure|array<int, string>|false|null  $changePasswordRouteAction
     * @param  list<string>|null  $changePasswordAliases
     */
    public function configure(
        ?bool $changePassword = null,
        string|Closure|array|false|null $changePasswordRouteAction = null,
        ?string $changePasswordRouteSlug = null,
        ?string $changePasswordRouteName = null,
        string|Closure|null $changePasswordResponse = null,
        int|false|null $changePasswordMaxAttempts = null,
        BackedEnum|string|null $changePasswordLayout = null,
        ?array $changePasswordAliases = null,
        ?Closure $requireWhen = null,
        ?bool $column = null,
        int|false|null $history = null,
        ?bool $requireWhenCompromised = null,
        ?bool $compromisedFailClosed = null,
        int|false|null $passwordExpireDays = null,
    ): static {
        $this->configureFeature(
            $this->getChangePasswordFeature(),
            $changePassword,
            $changePasswordRouteAction,
            $changePasswordRouteSlug,
            $changePasswordRouteName,
            $changePasswordResponse,
            $changePasswordMaxAttempts,
            $changePasswordLayout,
            $changePasswordAliases,
        );

        $this->passwordChangeRequirementPolicy = $requireWhen ?? $this->passwordChangeRequirementPolicy;
        $this->passwordChangeUsesColumn = $column ?? $this->passwordChangeUsesColumn;
        $this->passwordChangeWhenCompromised = $requireWhenCompromised ?? $this->passwordChangeWhenCompromised;
        $this->compromisedCheckFailsClosed = $compromisedFailClosed ?? $this->compromisedCheckFailsClosed;

        if ($history !== null) {
            $this->passwordChangeHistory = $history !== false && $history > 0 ? $history : false;
        }

        if ($passwordExpireDays !== null) {
            $this->passwordExpiresAfterDays = $passwordExpireDays !== false && $passwordExpireDays > 0 ? $passwordExpireDays : false;
        }

        return $this;
    }

    public function getChangePasswordFeature(): ChangePasswordFeature
    {
        return $this->fortress->getFeature(ChangePasswordFeature::class);
    }

    /**
     * Ends the sessions of an account taken over, like `Guardian::logoutEverywhere()`, and with
     * `requirePasswordChange` makes it choose a new password, told in the same alert.
     *
     * @param  Model&Authenticatable  $user
     */
    public function logoutEverywhere(Model $user, bool $requirePasswordChange = false): int
    {
        if (! $requirePasswordChange) {
            return $this->fortress->logoutEverywhere($user);
        }

        // First: without the column it throws before anything was done.
        $this->requirePasswordChange($user, alert: false);

        return $this->fortress->logoutEverywhere($user, notes: ['You will choose a new password the next time you log in.']);
    }

    /**
     * Before a new password is saved, for each fortress of the user: one used recently is refused. A reset is
     * not refused for keeping the current password otherwise. The previous one is kept once, on saving the
     * user, after every fortress checked it. Choosing it counts as the change asked for.
     *
     * @param  Model&Authenticatable  $user
     * @return array<string, mixed>|null
     */
    protected function checkHistory(Model $user, string $password, string $reason): ?array
    {
        $limit = $this->getPasswordHistoryLimit();

        if ($reason === 'invitation') {
            app(PasswordChangeTracker::class)->skipHistory($user);
        } elseif ($limit !== false) {
            $history = app(PasswordHistory::class);

            if (($reason === 'reset' && Hash::check($password, $user->getAuthPassword())) || $history->contains($user, $password, $limit)) {
                throw ChangePasswordException::recentlyUsed();
            }
        }

        return $this->clearedPasswordChangeColumn($user);
    }

    /**
     * Once the password typed on logging in was right. A change required by then doesn't ask this session for
     * the current password: it was just typed.
     *
     * @param  Model&Authenticatable  $user
     */
    protected function checkOnLogin(Model $user, string $password): void
    {
        $this->requireChangeIfCompromised($user, $password);
        $this->requireChangeIfExpired($user);

        if ($this->requiresPasswordChange($user)) {
            Session::put($this->sessionKey('required-on-login'), $user->getAuthIdentifier());
        } else {
            Session::forget($this->sessionKey('required-on-login'));
        }
    }

    /**
     * @param  Model&Authenticatable  $user
     */
    protected function requireChangeIfCompromised(Model $user, string $password): void
    {
        // Also once required: this session's page tells why.
        if (! $this->shouldRequireChangeWhenCompromised() || ! app(CompromisedPasswords::class)->isCompromised($user, $password)) {
            return;
        }

        $this->rememberPasswordChangeReason('compromised', $user);

        if (! $this->passwordChangeColumnRequiresIt($user)) {
            $this->requirePasswordChange($user, alert: false, reason: 'compromised');
        }
    }

    /**
     * Only on logging in with the password: a user who logs in another way, like with a provider, may never
     * have known the one made up for the account. Kept in the column, when there is one: a browser remembered
     * by "remember me" comes back in a new session, without this one's flag.
     *
     * @param  Model&Authenticatable  $user
     */
    protected function requireChangeIfExpired(Model $user): void
    {
        if (! $this->passwordHasExpired($user)) {
            Session::forget($this->sessionKey('expired'));

            return;
        }

        Session::put($this->sessionKey('expired'), $user->getAuthIdentifier());

        $column = $this->getPasswordChangeColumn();

        // Without an account event: an expired password records none.
        if ($column !== null && ! $this->passwordChangeColumnRequiresIt($user)) {
            $this->fillPasswordChangeColumn($user, $column);
        }

        if ($this->getPasswordChangeReason($user) === null) {
            $this->rememberPasswordChangeReason('expired', $user);
        }
    }

    /**
     * Whether this session's login with the password found the change required: then it was just typed.
     */
    public function passwordChangeRequiredOnLogin(Authenticatable $user): bool
    {
        return $this->sessionIsFor('required-on-login', $user);
    }

    /**
     * @param  Model&Authenticatable  $user
     */
    protected function passwordExpiredOnLogin(Model $user): bool
    {
        return $this->sessionIsFor('expired', $user) && $this->passwordHasExpired($user);
    }

    protected function sessionIsFor(string $name, Authenticatable $user): bool
    {
        $id = Session::get($this->sessionKey($name));

        return $id !== null && (string) $id === (string) $user->getAuthIdentifier();
    }

    public function requiresPasswordChange(?Authenticatable $user): bool
    {
        if (! $user instanceof Authenticatable || ! $this->getChangePasswordFeature()->isEnabled()) {
            return false;
        }

        if ($user instanceof Model && ($this->passwordChangeColumnRequiresIt($user) || $this->passwordExpiredOnLogin($user))) {
            return true;
        }

        return $this->passwordChangeRequirementPolicy instanceof Closure
            && ($this->passwordChangeRequirementPolicy)($user, $this->fortress) === true;
    }

    /**
     * Why this session's user must change the password, for its page to tell: `compromised` or `expired`. Kept
     * with the user it belongs to, the one logged in by default: another user of the session never sees it.
     */
    public function rememberPasswordChangeReason(string $reason, ?Authenticatable $user = null): void
    {
        Session::put($this->sessionKey('reason'), $reason);
        Session::put($this->sessionKey('reason-for'), ($user ?? $this->fortress->user())?->getAuthIdentifier());
    }

    public function getPasswordChangeReason(?Authenticatable $user = null): ?string
    {
        $user ??= $this->fortress->user();

        return $user instanceof Authenticatable && $this->sessionIsFor('reason-for', $user)
            ? Session::get($this->sessionKey('reason'))
            : null;
    }

    /**
     * Once the password changed: what this session's login found is no longer true.
     */
    public function forgetPasswordChangeSession(): void
    {
        foreach (['reason', 'reason-for', 'expired', 'required-on-login'] as $name) {
            Session::forget($this->sessionKey($name));
        }
    }

    protected function sessionKey(string $name): string
    {
        // Per guard, not per fortress: a user logged in to one fortress is logged in to all of its guard.
        return 'guardian.password-policy.'.$this->fortress->getGuard().'.'.$name;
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
        if (! $this->getChangePasswordFeature()->isEnabled()) {
            throw PasswordChangeConfigurationException::disabled($this->fortress->getId());
        }

        $column = $this->getPasswordChangeColumn()
            ?? throw PasswordChangeConfigurationException::columnDisabled($this->fortress->getId());

        $this->fillPasswordChangeColumn($user, $column);

        $details = array_filter(['reason' => $reason]);

        $this->fortress->recordAccountEvent($user, PasswordPolicyAccountEvent::PasswordChangeRequired, $details, notifyUser: $alert);
    }

    protected function fillPasswordChangeColumn(Model $user, string $column): void
    {
        $user->forceFill([$column => $this->passwordChangeColumnIsBoolean($user, $column) ? true : now()])->save();
    }

    /**
     * The value that marks the change as done, or null when the model has no such column.
     *
     * @return array<string, bool|null>|null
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
        return $this->getChangePasswordFeature()->isEnabled() && $this->passwordChangeUsesColumn;
    }

    /**
     * How many previous passwords, besides the current one, the user cannot choose again.
     */
    public function getPasswordHistoryLimit(): int|false
    {
        return $this->getChangePasswordFeature()->isEnabled() ? $this->passwordChangeHistory : false;
    }

    public function usesPasswordHistory(): bool
    {
        return $this->getPasswordHistoryLimit() !== false;
    }

    public function getPasswordExpiryDays(): int|false
    {
        return $this->getChangePasswordFeature()->isEnabled() ? $this->passwordExpiresAfterDays : false;
    }

    public function usesPasswordExpiry(): bool
    {
        return $this->getPasswordExpiryDays() !== false;
    }

    public function getPasswordChangedColumn(): string
    {
        return config('guardian-password-policy.columns.password_changed_at') ?? 'password_changed_at';
    }

    /**
     * Counted from the last change, which saving the user fills, or from `created_at` for an account saved
     * without the model, like by a bulk insert: the users already there got the time of the migration. A user without a password has none to expire. Only logging in with the
     * password requires the change for it.
     *
     * @param  Model&Authenticatable  $user
     */
    public function passwordHasExpired(Model $user): bool
    {
        $days = $this->getPasswordExpiryDays();

        if ($days === false || blank($user->getAuthPassword())) {
            return false;
        }

        $since = UserAttributes::get($user, $this->getPasswordChangedColumn()) ?? UserAttributes::get($user, 'created_at');

        return $since !== null && Carbon::parse($since)->addDays($days)->isPast();
    }

    public function hasPasswordChangeRequirementPolicy(): bool
    {
        return $this->passwordChangeRequirementPolicy instanceof Closure;
    }

    public function getPasswordChangeColumn(): ?string
    {
        if (! $this->passwordChangeUsesColumn) {
            return null;
        }

        return config('guardian-password-policy.columns.password_change_required_at') ?? 'password_change_required_at';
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

    public function getChangePasswordUrl(): ?string
    {
        return $this->getChangePasswordFeature()->getUrl();
    }
}
