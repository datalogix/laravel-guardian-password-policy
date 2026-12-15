<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false))]);
});

test('the password change migration is not loaded without the column', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->not->toContain('add_password_change_column_to_users_table');
});
