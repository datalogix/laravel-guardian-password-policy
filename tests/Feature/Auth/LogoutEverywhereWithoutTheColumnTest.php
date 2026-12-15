<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false))]);
});

test('without the column nobody is logged out', function () {
    $user = $this->createUser(['remember_token' => 'old-token']);

    expect(fn () => PasswordPolicyPlugin::get()->logoutEverywhere($user, requirePasswordChange: true))
        ->toThrow(PasswordChangeConfigurationException::class)
        ->and($user->fresh()->remember_token)->toBe('old-token');
});
