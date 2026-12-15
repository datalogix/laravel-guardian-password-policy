<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Commands;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false))]);
});

test('without the column it logs nobody out', function () {
    $user = $this->createUser(['remember_token' => 'old-token']);

    $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--logout' => true])
        ->assertFailed();

    expect($user->fresh()->remember_token)->toBe('old-token');
});

it('refuses a fortress without the column', function () {
    $this->artisan('guardian:require-password-change', ['--all' => true, '--force' => true])
        ->assertFailed();
});
