<?php

namespace Datalogix\GuardianPasswordPolicy\Support\Auth;

use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Database\UserAttributes;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use WeakMap;

/**
 * On saving a user whose password changed, however it was chosen: through Guardian, where the hooks of every
 * fortress of the user only check it, or by the application. Restarts the expiry and keeps the previous
 * password in the history once. Bound `scoped`, so a long-lived worker sees a column a migration adds later.
 */
class PasswordChangeTracker
{
    /**
     * The users whose replaced password is not kept, until their next save.
     *
     * @var WeakMap<Model, true>
     */
    protected WeakMap $withoutHistory;

    /**
     * @var array<string, array{stamp: bool, record: bool}>
     */
    protected array $models = [];

    /**
     * @var array<string, bool>
     */
    protected array $columns = [];

    public function __construct()
    {
        $this->withoutHistory = new WeakMap;
    }

    /**
     * Like the made-up password an invitation replaces: nobody ever chose it.
     */
    public function skipHistory(Model $user): void
    {
        $this->withoutHistory[$user] = true;
    }

    public function saving(Model $user): void
    {
        $skipHistory = isset($this->withoutHistory[$user]);
        unset($this->withoutHistory[$user]);

        if (! $user instanceof Authenticatable) {
            return;
        }

        ['stamp' => $stamp, 'record' => $record] = $this->models[$user::class] ??= $this->tracks($user);

        if (! $stamp && ! $record) {
            return;
        }

        $passwordChanged = $user->isDirty(UserAttributes::passwordColumn($user));

        if ($stamp && (! $user->exists || $passwordChanged)) {
            $this->stamp($user);
        }

        if ($record && $passwordChanged && $user->exists && ! $skipHistory) {
            app(PasswordHistory::class)->recordPrevious($user);
        }
    }

    /**
     * What the fortresses of this model with the plugin need: found on saving, so one registered late counts.
     *
     * @return array{stamp: bool, record: bool}
     */
    protected function tracks(Model $user): array
    {
        $tracks = ['stamp' => false, 'record' => false];

        foreach (Guardian::getFortresses() as $fortress) {
            if (! $fortress->hasPlugin(PasswordPolicyPlugin::class)) {
                continue;
            }

            if (! $model = $fortress->findUserModelClass()) {
                continue;
            }

            if (! $user instanceof $model) {
                continue;
            }

            $plugin = PasswordPolicyPlugin::for($fortress);
            $tracks['stamp'] = $tracks['stamp'] || $plugin->usesPasswordExpiry();
            $tracks['record'] = $tracks['record'] || $plugin->usesPasswordHistory();
        }

        return $tracks;
    }

    /**
     * Not over a time set on purpose, like one of the application.
     */
    protected function stamp(Model $user): void
    {
        $column = config('guardian-password-policy.columns.password_changed_at') ?? 'password_changed_at';

        if (! $user->isDirty($column) && $this->hasColumn($user, $column)) {
            $user->setAttribute($column, now());
        }
    }

    protected function hasColumn(Model $user, string $column): bool
    {
        if (array_key_exists($column, $user->getAttributes())) {
            return true;
        }

        $key = $user->getConnectionName().'|'.$user->getTable();

        return $this->columns[$key] ??= $user->getConnection()->getSchemaBuilder()->hasColumn($user->getTable(), $column);
    }
}
