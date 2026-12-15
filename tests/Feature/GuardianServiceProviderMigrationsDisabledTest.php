<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function ($app) {
    $app['config']->set('guardian.migrations', false);

    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))]);
});

test('the migrations are not loaded when disabled', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->not->toContain('add_password_change_column_to_users_table')
        ->and($paths)->not->toContain('create_password_histories_table');
});
