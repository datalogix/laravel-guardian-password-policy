<?php

namespace Datalogix\GuardianPasswordPolicy\Support\Auth;

use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Database\AuthenticatableType;
use Datalogix\Guardian\Support\Database\ForgetsUsers;
use Datalogix\Guardian\Support\Database\HasTable;
use Datalogix\Guardian\Support\Database\UserAttributes;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Hash;

/**
 * The hashes of the previous passwords of each user, shared by every fortress that logs it in.
 */
class PasswordHistory
{
    use ForgetsUsers, HasTable;

    public function table(): string
    {
        return config('guardian-password-policy.tables.password_histories') ?? 'guardian_password_histories';
    }

    public function count(Model $user): int
    {
        return $this->isAvailable() ? $this->scopeForUser($this->query(), $user)->count() : 0;
    }

    public function contains(Model $user, string $password, int $limit): bool
    {
        $this->ensureAvailable();

        return $this->latest($user, $limit)
            ->pluck('password')
            ->contains(fn (string $hash) => Hash::check($password, $hash));
    }

    public function record(Model $user, string $hash, int $limit): void
    {
        $this->ensureAvailable();

        $this->query()->insert([
            ...$this->userAttributes($user),
            'password' => $hash,
            'created_at' => now(),
        ]);

        $kept = $this->latest($user, max($limit, $this->largestLimit($user)))->pluck('id');

        $this->scopeForUser($this->query(), $user)->whereNotIn('id', $kept)->delete();
    }

    /**
     * The hash a user had before a password saved without the plugin's hook, kept for the fortresses of the
     * model with a history. Without the table it keeps nothing: refusing a previous password is what fails.
     */
    public function recordPrevious(Model $user): void
    {
        $previous = $user->getRawOriginal(UserAttributes::passwordColumn($user));
        $limit = $this->largestLimit($user);

        if (blank($previous) || $limit === 0 || ! $this->isAvailable()) {
            return;
        }

        $this->record($user, $previous, $limit);
    }

    /**
     * The rows are shared: a fortress keeping fewer must not trim those another one still checks.
     */
    protected function largestLimit(Model $user): int
    {
        $limits = [0];

        foreach (Guardian::getFortresses() as $fortress) {
            if ($fortress->hasUser($user) && ($limit = PasswordPolicyPlugin::tryFor($fortress)?->getPasswordHistoryLimit() ?? false) !== false) {
                $limits[] = $limit;
            }
        }

        return max($limits);
    }

    /**
     * Without the table, previous passwords would be accepted without any sign of it.
     */
    protected function ensureAvailable(): void
    {
        if (! $this->isAvailable()) {
            throw PasswordChangeConfigurationException::historyTableMissing($this->table());
        }
    }

    protected function latest(Model $user, int $limit): Builder
    {
        return $this->scopeForUser($this->query(), $user)
            ->orderByDesc('id')
            ->limit($limit);
    }

    /**
     * @return array{authenticatable_type: string, authenticatable_id: string}
     */
    protected function userAttributes(Model $user): array
    {
        return [
            'authenticatable_type' => AuthenticatableType::of($user),
            'authenticatable_id' => (string) $user->getKey(),
        ];
    }

    protected function scopeForUser(Builder $query, Model $user): Builder
    {
        return $query
            ->whereIn('authenticatable_type', AuthenticatableType::candidates($user))
            ->where('authenticatable_id', (string) $user->getKey());
    }
}
