<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->argv = $_SERVER['argv'];
    $_SERVER['argv'] = ['artisan', 'migrate:rollback'];
});

afterEach(function () {
    $_SERVER['argv'] = $this->argv;
});

test('rolling back finds the migrations of features turned off', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->toContain('add_password_change_column_to_users_table', 'create_password_histories_table');
});
