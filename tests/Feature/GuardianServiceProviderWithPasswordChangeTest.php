<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())]);
});

test('the password change migration is loaded only with the feature', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->toContain('add_password_change_column_to_users_table')
        ->and($paths)->not->toContain('create_password_histories_table');
});

test('the password history migration is not loaded without the history', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->not->toContain('create_password_histories_table');
});
