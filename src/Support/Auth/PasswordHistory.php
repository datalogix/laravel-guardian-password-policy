<?php

namespace Datalogix\GuardianPasswordPolicy\Support\Auth;

use Datalogix\Guardian\Exceptions\UnsupportedAuthGuardException;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPluginKit\Support\AuthenticatableType;
use Datalogix\GuardianPluginKit\Support\Concerns\ForgetsUsers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;

/**
 * The hashes of the previous passwords of each user, shared by every fortress that signs it in.
 */
class PasswordHistory
{
    use ForgetsUsers;

    protected bool $available = false;

    public function table(): string
    {
        return config('guardian-password-policy.table') ?? 'password_histories';
    }

    public function connectionName(): ?string
    {
        return config('guardian.database_connection');
    }

    protected function query(): Builder
    {
        return DB::connection($this->connectionName())->table($this->table());
    }

    /**
     * Remembered once found, for the request: a missing table is looked for again, as a migration may create it.
     */
    public function isAvailable(): bool
    {
        return $this->available = $this->available || Schema::connection($this->connectionName())->hasTable($this->table());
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
     * The rows are shared: a fortress keeping fewer must not trim those another one still checks.
     */
    protected function largestLimit(Model $user): int
    {
        $limits = [0];

        foreach (Guardian::getFortresses() as $fortress) {
            try {
                $sharesTheModel = $user instanceof Authenticatable && is_a($user, $fortress->authModelClass()) && $fortress->canAccess($user);
            } catch (UnsupportedAuthGuardException) {
                $sharesTheModel = false;
            }

            if ($sharesTheModel && $fortress->hasPlugin(PasswordPolicyPlugin::class) && ($limit = PasswordPolicyPlugin::for($fortress)->getPasswordHistoryLimit()) !== false) {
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
