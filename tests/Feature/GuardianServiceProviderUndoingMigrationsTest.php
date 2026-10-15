<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\GuardianPasswordPolicy\Tests\TestCase;

class GuardianServiceProviderUndoingMigrationsTest extends TestCase
{
    protected array $argv = [];

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $this->argv = $_SERVER['argv'];
        $_SERVER['argv'] = ['artisan', 'migrate:rollback'];
    }

    protected function tearDown(): void
    {
        $_SERVER['argv'] = $this->argv;

        parent::tearDown();
    }

    public function test_rolling_back_finds_the_migrations_of_features_turned_off(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringContainsString('add_password_change_column_to_users_table', $paths);
        $this->assertStringContainsString('create_password_histories_table', $paths);
    }
}
