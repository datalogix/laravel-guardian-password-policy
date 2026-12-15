<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Exceptions\TableConfigurationException;
use Illuminate\Support\Facades\Schema;

function migrate(string $direction): void
{
    $paths = array_slice((fn () => $this->packageMigrationPaths())->call(test()), 0, 2);

    foreach ($direction === 'down' ? array_reverse($paths) : $paths as $path) {
        (require $path)->{$direction}();
    }
}

function assertMigrated(bool $migrated): void
{
    $dropsColumnsOnRollback = (fn () => $this->dropsColumnsOnRollback())->call(test());

    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBe($migrated || ! $dropsColumnsOnRollback, 'users.password_change_required_at')
        ->and(Schema::hasTable('guardian_password_histories'))->toBe($migrated);
}

test('rolling back removes what they added and nothing else', function () {
    assertMigrated(true);

    migrate('down');

    assertMigrated(false);
    expect(Schema::hasColumns('users', ['id', 'name', 'email', 'password']))->toBeTrue();
});

test('they run again after a rollback', function () {
    migrate('down');
    migrate('up');

    assertMigrated(true);
    $this->createUser(['password_change_required_at' => now()]);
});

test('running them twice changes nothing', function () {
    migrate('up');

    assertMigrated(true);
});

test('the column goes on every configured users table', function () {
    Schema::create('admins', fn ($table) => $table->id());
    config(['guardian.tables.users' => ['users', 'admins']]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->down();
    $migration->up();

    expect(Schema::hasColumn('users', 'password_change_required_at'))->toBeTrue()
        ->and(Schema::hasColumn('admins', 'password_change_required_at'))->toBeTrue();

    $migration->down();

    expect(Schema::hasColumn('admins', 'password_change_required_at'))->toBe(! $this->dropsColumnsOnRollback())
        ->and(Schema::hasColumns('admins', ['id']))->toBeTrue();
});

test('the column needs the users table', function () {
    config(['guardian.tables.users' => ['missing_table']]);

    expect(fn () => (require $this->packageMigrationPaths()[0])->up())
        ->toThrow(TableConfigurationException::class, 'The users table [missing_table], of `guardian.tables.users`, does not exist');
});

test('a table of the application with the same name is not taken over', function () {
    Schema::drop('guardian_password_histories');
    Schema::create('guardian_password_histories', fn ($blueprint) => $blueprint->id());

    expect(fn () => (require $this->packageMigrationPaths()[1])->up())
        ->toThrow(TableConfigurationException::class, 'A [guardian_password_histories] table already exists but is missing the columns [authenticatable_type], [authenticatable_id], [password], [created_at] Guardian expects.');
});

test('the user keys are kept as strings for uuids and ulids', function () {
    expect(['varchar', 'string', 'text'])->toContain(Schema::getColumnType('guardian_password_histories', 'authenticatable_id'));
});
