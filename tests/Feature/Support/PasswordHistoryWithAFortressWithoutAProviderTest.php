<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\BareGuard;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function ($app) {
    $app['auth']->extend('bare', fn () => new BareGuard);
    $app['config']->set('auth.guards.bare', ['driver' => 'bare']);

    $this->withFortresses(fn (): array => [
        Fortress::make()->basic()->default()->plugin(PasswordPolicyPlugin::make(history: 2)),
        Fortress::make()->id('bare')->path('bare')->guard('bare')->passwordConfirmation()->plugin(PasswordPolicyPlugin::make(history: 5)),
    ]);
});

test('a fortress without a provider does not count for the limit', function () {
    $user = $this->createUser(['password' => Hash::make('first')]);
    $history = app(PasswordHistory::class);

    foreach (['second', 'third', 'fourth'] as $password) {
        $user->update(['password' => Hash::make($password)]);
    }

    expect($history->count($user))->toBe(2)
        ->and($history->contains($user, 'third', 2))->toBeTrue()
        ->and($history->contains($user, 'first', 5))->toBeFalse();
});
