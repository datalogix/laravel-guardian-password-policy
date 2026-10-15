<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Illuminate\Support\Facades\Artisan;

class GuardianServiceProviderTest extends TestCase
{
    protected function withPasswordChange(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())];
    }

    #[WithFortresses('withPasswordChange')]
    public function test_password_change_migration_is_loaded_only_with_the_feature(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringContainsString('add_password_change_column_to_users_table', $paths);
        $this->assertStringNotContainsString('create_password_histories_table', $paths);
    }

    public function test_password_change_migration_is_not_loaded_without_the_feature(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringNotContainsString('add_password_change_column_to_users_table', $paths);
    }

    protected function withPasswordChangeWithoutColumn(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false))];
    }

    #[WithFortresses('withPasswordChangeWithoutColumn')]
    public function test_password_change_migration_is_not_loaded_without_the_column(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringNotContainsString('add_password_change_column_to_users_table', $paths);
    }

    protected function withPasswordHistory(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))];
    }

    #[WithFortresses('withPasswordHistory')]
    public function test_password_history_migration_is_loaded_only_with_the_history(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringContainsString('create_password_histories_table', $paths);
    }

    #[WithFortresses('withPasswordChange')]
    public function test_password_history_migration_is_not_loaded_without_the_history(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringNotContainsString('create_password_histories_table', $paths);
    }

    public function test_the_require_password_change_command_is_registered(): void
    {
        $this->assertArrayHasKey('guardian:require-password-change', Artisan::all());
    }
}
