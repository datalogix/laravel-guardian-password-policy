<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\FortressRegistry;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyServiceProvider;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Fixtures\Admin;
use Datalogix\GuardianPluginKit\Testing\Fixtures\OtherConnectionAdmin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;
use RuntimeException;

class ConfigTest extends TestCase
{
    public function test_the_table_can_be_renamed(): void
    {
        // An application has one set of tables, and index names are database-wide.
        Schema::drop('password_histories');

        config(['guardian-password-policy.table' => 'guardian_password_histories']);

        $passwordHistories = $this->packageMigrationPaths()[1];
        (require $passwordHistories)->up();

        $this->assertTrue(Schema::hasTable('guardian_password_histories'));

        app(PasswordHistory::class)->record($this->createUser(), 'old-hash', 5);

        $this->assertDatabaseHas('guardian_password_histories', ['password' => 'old-hash']);

        (require $passwordHistories)->down();

        $this->assertFalse(Schema::hasTable('guardian_password_histories'));
    }

    public function test_a_missing_users_table_stops_the_migration_before_changing_any_table(): void
    {
        Schema::create('admins', function ($table) {
            $table->id();
        });

        config(['guardian.tables.users' => ['admins', 'missing_table']]);

        $migration = require $this->packageMigrationPaths()[0];

        try {
            $migration->up();
            $this->fail('The migration ran with a missing users table.');
        } catch (RuntimeException $exception) {
            $this->assertStringContainsString('[missing_table] table of guardian.tables.users does not exist', $exception->getMessage());
        }

        $this->assertFalse(Schema::hasColumn('admins', 'password_change_required_at'));

        // Rolling back skips the table that is not there.
        $migration->down();
    }

    public function test_a_pretended_migration_lists_the_changes_without_checking_the_tables(): void
    {
        $migration = require $this->packageMigrationPaths()[0];
        $migration->down();

        $queries = DB::connection()->pretend(fn () => $migration->up());

        $alters = array_filter(array_column($queries, 'query'), fn (string $query): bool => str_starts_with($query, 'alter table'));

        $this->assertStringContainsString('password_change_required_at', implode("\n", $alters));
        $this->assertFalse(Schema::hasColumn('users', 'password_change_required_at'));
    }

    public function test_a_users_model_class_puts_the_column_on_its_own_connection(): void
    {
        config(['database.connections.admins' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']]);

        Schema::connection('admins')->create('admins', function ($table) {
            $table->id();
        });

        // A table with the same name on the default connection must be left alone.
        Schema::create('admins', function ($table) {
            $table->id();
        });

        config(['guardian.tables.users' => ['users', OtherConnectionAdmin::class]]);

        $migration = require $this->packageMigrationPaths()[0];
        $migration->up();

        $this->assertTrue(Schema::connection('admins')->hasColumn('admins', 'password_change_required_at'));
        $this->assertFalse(Schema::hasColumn('admins', 'password_change_required_at'));

        $migration->down();

        $this->assertFalse(Schema::connection('admins')->hasColumn('admins', 'password_change_required_at'));
        $this->assertFalse(Schema::hasColumn('users', 'password_change_required_at'));
    }

    public function test_without_configured_users_tables_the_models_of_the_fortresses_using_the_column_get_it(): void
    {
        $this->app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => Admin::class]);
        $this->app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);

        Schema::create('admins', function ($table) {
            $table->id();
        });

        $registry = new FortressRegistry;
        $registry->register(Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make()));
        $registry->register(Fortress::make()->admin()->guard('admin')->plugin(PasswordPolicyPlugin::make()));
        $this->app->instance(FortressRegistry::class, $registry);

        config(['guardian.tables.users' => null]);

        $migration = require $this->packageMigrationPaths()[0];
        $migration->down();
        $migration->up();

        $this->assertTrue(Schema::hasColumn('users', 'password_change_required_at'));
        $this->assertTrue(Schema::hasColumn('admins', 'password_change_required_at'));

        $migration->down();

        $this->assertFalse(Schema::hasColumn('users', 'password_change_required_at'));
        $this->assertFalse(Schema::hasColumn('admins', 'password_change_required_at'));
    }

    public function test_without_configured_users_tables_a_fortress_without_the_column_leaves_its_table_alone(): void
    {
        $this->app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => Admin::class]);
        $this->app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);

        Schema::create('admins', function ($table) {
            $table->id();
        });

        $registry = new FortressRegistry;
        $registry->register(Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make()));
        $registry->register(Fortress::make()->admin()->guard('admin'));
        $this->app->instance(FortressRegistry::class, $registry);

        config(['guardian.tables.users' => null]);

        $migration = require $this->packageMigrationPaths()[0];
        $migration->down();
        $migration->up();

        $this->assertTrue(Schema::hasColumn('users', 'password_change_required_at'));
        $this->assertFalse(Schema::hasColumn('admins', 'password_change_required_at'));
    }

    public function test_without_configured_users_tables_or_an_eloquent_provider_the_users_table_gets_the_column(): void
    {
        $this->app['config']->set('auth.providers.database_users', ['driver' => 'database', 'table' => 'users']);
        $this->app['config']->set('auth.guards.database', ['driver' => 'session', 'provider' => 'database_users']);

        $registry = new FortressRegistry;
        $registry->register(Fortress::make()->basic()->guard('database')->plugin(PasswordPolicyPlugin::make()));
        $this->app->instance(FortressRegistry::class, $registry);

        config(['guardian.tables.users' => null]);

        $migration = require $this->packageMigrationPaths()[0];
        $migration->down();
        $migration->up();

        $this->assertTrue(Schema::hasColumn('users', 'password_change_required_at'));
    }

    public function test_a_missing_table_of_a_fortress_model_names_the_fortress(): void
    {
        $this->app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => Admin::class]);
        $this->app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);

        $registry = new FortressRegistry;
        $registry->register(Fortress::make()->admin()->guard('admin')->plugin(PasswordPolicyPlugin::make()));
        $this->app->instance(FortressRegistry::class, $registry);

        config(['guardian.tables.users' => null]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The [admins] table of the model ['.Admin::class.'] of the [admin] fortress does not exist.');

        (require $this->packageMigrationPaths()[0])->up();
    }

    public function test_the_history_lives_on_guardians_connection(): void
    {
        config([
            'database.connections.guardian' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => ''],
            'guardian.database_connection' => 'guardian',
        ]);

        $passwordHistories = $this->packageMigrationPaths()[1];
        (require $passwordHistories)->up();

        $this->assertTrue(Schema::connection('guardian')->hasTable('password_histories'));

        app(PasswordHistory::class)->record($this->createUser(), 'old-hash', 5);

        $this->assertSame(1, DB::connection('guardian')->table('password_histories')->where('password', 'old-hash')->count());
        $this->assertDatabaseCount('password_histories', 0);

        (require $passwordHistories)->down();

        $this->assertFalse(Schema::connection('guardian')->hasTable('password_histories'));
        $this->assertTrue(Schema::hasTable('password_histories'));
    }

    public function test_the_migrations_are_published_with_guardians(): void
    {
        $paths = ServiceProvider::pathsToPublish(PasswordPolicyServiceProvider::class, 'guardian-migrations');

        $this->assertSame([realpath(dirname(__DIR__, 2).'/database/migrations')], array_map('realpath', array_keys($paths)));
        $this->assertSame([database_path('migrations')], array_values($paths));
    }

    public function test_the_column_can_be_renamed(): void
    {
        config(['guardian-password-policy.column' => 'guardian_password_change_required_at']);

        $migration = require $this->packageMigrationPaths()[0];
        $migration->up();

        $this->assertTrue(Schema::hasColumn('users', 'guardian_password_change_required_at'));

        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
        $user = $this->createUser(['guardian_password_change_required_at' => now()]);

        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->passwordChangeColumnRequiresIt($user->fresh()));
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->passwordChangeColumnRequiresIt($this->createUser(['password_change_required_at' => now()])));

        $migration->down();

        $this->assertFalse(Schema::hasColumn('users', 'guardian_password_change_required_at'));
        $this->assertTrue(Schema::hasColumn('users', 'password_change_required_at'));
    }
}
