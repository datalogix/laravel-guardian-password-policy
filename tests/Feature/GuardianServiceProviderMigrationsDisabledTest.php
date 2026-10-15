<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;

class GuardianServiceProviderMigrationsDisabledTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))];
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('guardian.migrations', false);
    }

    public function test_the_migrations_are_not_loaded_when_disabled(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringNotContainsString('add_password_change_column_to_users_table', $paths);
        $this->assertStringNotContainsString('create_password_histories_table', $paths);
    }
}
