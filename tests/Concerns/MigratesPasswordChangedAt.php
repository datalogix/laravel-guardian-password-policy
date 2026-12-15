<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Concerns;

/**
 * The column the expiry and the tracking of password changes read, which no fortress of the tests migrates.
 */
trait MigratesPasswordChangedAt
{
    protected const MIGRATION = __DIR__.'/../../database/migrations/2026_01_01_000902_add_password_changed_at_column_to_users_table.php';

    protected function packageMigrationPaths(): array
    {
        return [...parent::packageMigrationPaths(), static::MIGRATION];
    }
}
