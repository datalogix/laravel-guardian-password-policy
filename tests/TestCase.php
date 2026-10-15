<?php

namespace Datalogix\GuardianPasswordPolicy\Tests;

use Datalogix\GuardianPasswordPolicy\PasswordPolicyServiceProvider;
use Datalogix\GuardianPluginKit\Testing\TestCase as GuardianTestCase;

/**
 * Guardian's own test case, with the plugin installed.
 */
abstract class TestCase extends GuardianTestCase
{
    protected function getPackageProviders($app): array
    {
        return [...parent::getPackageProviders($app), PasswordPolicyServiceProvider::class];
    }

    protected function getEnvironmentSetUp($app): void
    {
        if ($this->usesFixtureViews()) {
            $app['view']->prependNamespace('guardian', __DIR__.'/Fixtures/views/guardian');
        }

        parent::getEnvironmentSetUp($app);
    }

    protected function packageMigrationPaths(): array
    {
        $base = dirname(__DIR__).'/database/migrations';

        return [
            "{$base}/2026_01_01_000003_add_password_change_column_to_users_table.php",
            "{$base}/2026_01_01_000004_create_password_histories_table.php",
            ...parent::packageMigrationPaths(),
        ];
    }
}
