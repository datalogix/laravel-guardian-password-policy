<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Exceptions\TableConfigurationException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\FortressRegistry;
use Datalogix\Guardian\Testing\Fixtures\Admin;
use Datalogix\Guardian\Testing\Fixtures\OtherConnectionAdmin;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyServiceProvider;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;

test('the table can be renamed', function () {
    // An application has one set of tables, and index names are database-wide.
    Schema::drop('guardian_password_histories');

    config(['guardian-password-policy.tables.password_histories' => 'custom_password_histories']);

    $passwordHistories = $this->packageMigrationPaths()[1];
    (require $passwordHistories)->up();

    expect(Schema::hasTable('custom_password_histories'))->toBeTrue();

    app(PasswordHistory::class)->record($this->createUser(), 'old-hash', 5);

    $this->assertDatabaseHas('custom_password_histories', ['password' => 'old-hash']);

    (require $passwordHistories)->down();

    expect(Schema::hasTable('custom_password_histories'))->toBeFalse();
});

test('a missing users table stops the migration before changing any table', function () {
    Schema::create('admins', function ($table) {
        $table->id();
    });

    config(['guardian.tables.users' => ['admins', 'missing_table']]);

    $migration = require $this->packageMigrationPaths()[0];

    expect(fn () => $migration->up())
        ->toThrow(TableConfigurationException::class, 'The users table [missing_table], of `guardian.tables.users`, does not exist')
        ->and(Schema::hasColumn('admins', 'password_change_required_at'))->toBeFalse();

    // Rolling back skips the table that is not there.
    $migration->down();
});

test('a pretended migration lists the changes without checking the tables', function () {
    Schema::table('users', fn ($table) => $table->dropColumn('password_change_required_at'));
    $migration = require $this->packageMigrationPaths()[0];

    $queries = DB::connection()->pretend(fn () => $migration->up());

    $alters = array_filter(array_column($queries, 'query'), fn (string $query): bool => str_starts_with($query, 'alter table'));

    expect(implode("\n", $alters))->toContain('password_change_required_at')
        ->and(Schema::hasColumn('users', 'password_change_required_at'))->toBeFalse();
});

test('a users model class puts the column on its own connection', function () {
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

    expect(Schema::connection('admins')->hasColumn('admins', 'password_change_required_at'))->toBeTrue()
        ->and(Schema::hasColumn('admins', 'password_change_required_at'))->toBeFalse();

    $migration->down();

    expect(Schema::connection('admins')->hasColumn('admins', 'password_change_required_at'))->toBe(! $this->dropsColumnsOnRollback('admins'))
        ->and(Schema::hasColumn('users', 'password_change_required_at'))->toBe(! $this->dropsColumnsOnRollback());
});

test('without configured users tables the models of the fortresses using the column get it', function () {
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

    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeTrue()
        ->and(Schema::hasColumn('admins', 'password_change_required_at'))->toBeTrue();

    $migration->down();

    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBe(! $this->dropsColumnsOnRollback())
        ->and(Schema::hasColumn('admins', 'password_change_required_at'))->toBe(! $this->dropsColumnsOnRollback());
});

test('without configured users tables a fortress without the column leaves its table alone', function () {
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

    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeTrue()
        ->and(Schema::hasColumn('admins', 'password_change_required_at'))->toBeFalse();
});

test('without configured users tables or an eloquent provider the users table gets the column', function () {
    $this->app['config']->set('auth.providers.database_users', ['driver' => 'database', 'table' => 'users']);
    $this->app['config']->set('auth.guards.database', ['driver' => 'session', 'provider' => 'database_users']);

    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->basic()->guard('database')->plugin(PasswordPolicyPlugin::make()));
    $this->app->instance(FortressRegistry::class, $registry);

    config(['guardian.tables.users' => null]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->down();
    $migration->up();

    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeTrue();
});

test('a missing table of a fortress model names the fortress', function () {
    $this->app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => Admin::class]);
    $this->app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);

    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->admin()->guard('admin')->plugin(PasswordPolicyPlugin::make()));
    $this->app->instance(FortressRegistry::class, $registry);

    config(['guardian.tables.users' => null]);

    expect(fn () => (require $this->packageMigrationPaths()[0])->up())
        ->toThrow(TableConfigurationException::class, 'The users table [admins], of the model ['.Admin::class.'] of the fortress [admin], does not exist');
});

test('the history lives on guardians connection', function () {
    config([
        'database.connections.guardian' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => ''],
        'guardian.database_connection' => 'guardian',
    ]);

    $passwordHistories = $this->packageMigrationPaths()[1];
    (require $passwordHistories)->up();

    expect(Schema::connection('guardian')->hasTable('guardian_password_histories'))->toBeTrue();

    app(PasswordHistory::class)->record($this->createUser(), 'old-hash', 5);

    expect(DB::connection('guardian')->table('guardian_password_histories')->where('password', 'old-hash')->count())->toBe(1);
    $this->assertDatabaseCount('guardian_password_histories', 0);

    (require $passwordHistories)->down();

    expect(Schema::connection('guardian')->hasTable('guardian_password_histories'))->toBeFalse()
        ->and(Schema::hasTable('guardian_password_histories'))->toBeTrue();
});

test('the migrations are published with guardians', function () {
    $paths = ServiceProvider::pathsToPublish(PasswordPolicyServiceProvider::class, 'guardian-migrations');

    expect(array_map(realpath(...), array_keys($paths)))->toBe([realpath(dirname(__DIR__, 2).'/database/migrations')])
        ->and(array_values($paths))->toBe([database_path('migrations')]);
});

test('the column can be renamed', function () {
    config(['guardian-password-policy.columns.password_change_required_at' => 'guardian_password_change_required_at']);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->up();

    expect(Schema::hasColumn('users', 'guardian_password_change_required_at'))->toBeTrue();

    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
    $user = $this->createUser(['guardian_password_change_required_at' => now()]);

    expect(PasswordPolicyPlugin::for($fortress)->passwordChangeColumnRequiresIt($user->fresh()))->toBeTrue()
        ->and(PasswordPolicyPlugin::for($fortress)->passwordChangeColumnRequiresIt($this->createUser(['password_change_required_at' => now()])))->toBeFalse();

    $migration->down();

    expect(Schema::hasColumn('users', 'guardian_password_change_required_at'))->toBe(! $this->dropsColumnsOnRollback())
        ->and(Schema::hasColumn('users', 'password_change_required_at'))->toBeTrue();
});
