<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\MigratesPasswordChangedAt;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\TracksPasswordChanges;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(MigratesPasswordChangedAt::class, TracksPasswordChanges::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->product()->default()->plugin(PasswordPolicyPlugin::make(history: 1)),
        Fortress::make()->basic()->id('other')->path('other')->plugin(PasswordPolicyPlugin::make(history: 3)),
    ]);
});

beforeEach(function () {
    Notification::fake();
});

test('fortresses sharing the model keep each change once and each refuses with its history', function () {
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password-0')]);

    foreach (['password-1', 'password-2', 'password-3'] as $password) {
        $this->resetPassword($user->fresh(), $password);
    }

    expect(app(PasswordHistory::class)->count($user))->toBe(3);

    // Within the one of the default fortress, but not of the other one.
    expect(fn () => $this->resetPassword($user->fresh(), 'password-0'))
        ->toThrow('You used this password recently. Choose another one.');
});
