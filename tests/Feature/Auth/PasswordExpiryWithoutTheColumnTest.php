<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\LogsInWithAnExpiredPassword;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\MigratesPasswordChangedAt;
use Illuminate\Support\Facades\Notification;
use Throwable;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(MigratesPasswordChangedAt::class, LogsInWithAnExpiredPassword::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(passwordExpireDays: 90, column: false))]);
});

beforeEach(function () {
    Notification::fake();
});

test('the expiry alone is enough for the page', function () {
    expect(fn () => PasswordPolicyPlugin::get()->validate(Guardian::getDefaultFortress()))->not->toThrow(Throwable::class);
});

test('without the column the login still requires it', function () {
    $user = $this->createExpiredUser();
    $this->loginWithTheCurrentPassword();

    expect(PasswordPolicyPlugin::get()->requiresPasswordChange($user))->toBeTrue();

    app(ChangePassword::class)(['password' => 'A-new-safe-password-1', 'password_confirmation' => 'A-new-safe-password-1']);

    expect(PasswordPolicyPlugin::get()->requiresPasswordChange($user->fresh()))->toBeFalse();
});
