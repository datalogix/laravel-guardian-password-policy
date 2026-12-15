<?php

namespace Datalogix\GuardianPasswordPolicy\Tests;

use Datalogix\Guardian\Testing\TestCase as GuardianTestCase;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyServiceProvider;

/**
 * Guardian's own test case, with the plugin installed.
 */
abstract class TestCase extends GuardianTestCase
{
    protected function getPackageProviders($app): array
    {
        return [...parent::getPackageProviders($app), PasswordPolicyServiceProvider::class];
    }

    protected function fixtureViewPaths(): array
    {
        return [__DIR__.'/Fixtures/views/guardian'];
    }

    protected function packageMigrationPaths(): array
    {
        $base = dirname(__DIR__).'/database/migrations';

        return [
            "{$base}/2026_01_01_000900_add_password_change_column_to_users_table.php",
            "{$base}/2026_01_01_000901_create_password_histories_table.php",
            ...parent::packageMigrationPaths(),
        ];
    }
}
