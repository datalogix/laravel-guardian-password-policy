<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\Admin;
use Datalogix\Guardian\Testing\Fixtures\BareGuard;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\MigratesPasswordChangedAt;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\TracksPasswordChanges;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(MigratesPasswordChangedAt::class, TracksPasswordChanges::class);

defineEnvironment(function ($app) {
    $app['auth']->extend('bare', fn () => new BareGuard);
    $app['config']->set('auth.guards.bare', ['driver' => 'bare']);
    $app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);
    $app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => Admin::class]);

    $this->withFortresses(fn (): array => [
        Fortress::make()->basic()->default(),
        Fortress::make()->id('admin')->path('admin')->guard('admin')->passwordConfirmation()->plugin(PasswordPolicyPlugin::make(history: 2, passwordExpireDays: 90)),
        Fortress::make()->id('bare')->path('bare')->guard('bare')->passwordConfirmation()->plugin(PasswordPolicyPlugin::make(history: 2, passwordExpireDays: 90)),
    ]);
});

test('the fortresses of another model or without a provider are skipped', function () {
    $user = $this->createUser(['password' => Hash::make('first-password'), 'password_changed_at' => now()->subDays(91)]);

    $user->update(['password' => 'second-password']);

    expect($this->changedAt($user)->isSameDay(now()->subDays(91)))->toBeTrue()
        ->and(app(PasswordHistory::class)->count($user))->toBe(0);
});
