<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 1)),
        Fortress::make()->admin()->plugin(PasswordPolicyPlugin::make(history: 3)),
    ]);
});

test('a fortress keeping fewer does not trim those another one checks', function () {
    $user = $this->createUser();
    $history = app(PasswordHistory::class);

    foreach (['first', 'second', 'third'] as $password) {
        $history->record($user, Hash::make($password), 1);
    }

    expect($history->count($user))->toBe(3)
        ->and($history->contains($user, 'first', 3))->toBeTrue();
});

test('a user without a previous password keeps nothing', function () {
    $user = new User(['password' => Hash::make('first')]);

    app(PasswordHistory::class)->recordPrevious($user);

    expect(app(PasswordHistory::class)->count($user))->toBe(0);
});
