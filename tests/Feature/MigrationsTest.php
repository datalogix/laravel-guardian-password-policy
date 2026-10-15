<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Support\Facades\Schema;
use RuntimeException;

class MigrationsTest extends TestCase
{
    protected function migrate(string $direction): void
    {
        $paths = array_slice($this->packageMigrationPaths(), 0, 2);

        foreach ($direction === 'down' ? array_reverse($paths) : $paths as $path) {
            (require $path)->{$direction}();
        }
    }

    protected function assertMigrated(bool $migrated): void
    {
        $this->assertSame($migrated, Schema::hasColumn('users', 'password_change_required_at'), 'users.password_change_required_at');
        $this->assertSame($migrated, Schema::hasTable('password_histories'));
    }

    public function test_rolling_back_removes_what_they_added_and_nothing_else(): void
    {
        $this->assertMigrated(true);

        $this->migrate('down');

        $this->assertMigrated(false);
        $this->assertTrue(Schema::hasColumns('users', ['id', 'name', 'email', 'password']));
    }

    public function test_they_run_again_after_a_rollback(): void
    {
        $this->migrate('down');
        $this->migrate('up');

        $this->assertMigrated(true);
        $this->createUser(['password_change_required_at' => now()]);
    }

    public function test_running_them_twice_changes_nothing(): void
    {
        $this->migrate('up');

        $this->assertMigrated(true);
    }

    public function test_the_column_goes_on_every_configured_users_table(): void
    {
        Schema::create('admins', fn ($table) => $table->id());
        config(['guardian.tables.users' => ['users', 'admins']]);

        $migration = require $this->packageMigrationPaths()[0];
        $migration->down();
        $migration->up();

        $this->assertTrue(Schema::hasColumn('users', 'password_change_required_at'));
        $this->assertTrue(Schema::hasColumn('admins', 'password_change_required_at'));

        $migration->down();

        $this->assertFalse(Schema::hasColumn('admins', 'password_change_required_at'));
        $this->assertTrue(Schema::hasColumns('admins', ['id']));
    }

    public function test_the_column_needs_the_users_table(): void
    {
        config(['guardian.tables.users' => ['missing_table']]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('[missing_table] table of guardian.tables.users does not exist');

        (require $this->packageMigrationPaths()[0])->up();
    }

    public function test_a_table_of_the_application_with_the_same_name_is_not_taken_over(): void
    {
        Schema::drop('password_histories');
        Schema::create('password_histories', fn ($blueprint) => $blueprint->id());

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('[password_histories] table already exists but is missing columns Guardian expects.');

        (require $this->packageMigrationPaths()[1])->up();
    }

    public function test_the_user_keys_are_kept_as_strings_for_uuids_and_ulids(): void
    {
        $this->assertContains(Schema::getColumnType('password_histories', 'authenticatable_id'), ['varchar', 'string', 'text']);
    }
}
