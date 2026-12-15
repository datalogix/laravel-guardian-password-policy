<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))]);
});

test('the password history migration is loaded only with the history', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->toContain('create_password_histories_table');
});
