<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\ResetPassword;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianPasswordPolicy\Exceptions\ChangePasswordException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use RuntimeException;

function resetTo(string $email, string $token, string $password): void
{
    app(ResetPassword::class)([
        'token' => $token,
        'identifier' => $email,
        'password' => $password,
        'password_confirmation' => $password,
    ]);
}

test('a reset counts as the password change the fortress asked for', function () {
    Guardian::getCurrentOrDefaultFortress()->plugin(PasswordPolicyPlugin::make());

    $user = $this->createUser();
    PasswordPolicyPlugin::get()->requirePasswordChange($user);

    app(ResetPassword::class)([
        'token' => Password::broker()->createToken($user),
        'identifier' => $user->email,
        'password' => 'NewPassword123!',
        'password_confirmation' => 'NewPassword123!',
    ]);

    expect($user->fresh()->password_change_required_at)->toBeNull()
        ->and(PasswordPolicyPlugin::get()->requiresPasswordChange($user->fresh()))->toBeFalse();
});

it('refuses a previous password and keeps the token with a history', function () {
    Guardian::getCurrentOrDefaultFortress()->plugin(PasswordPolicyPlugin::make(history: 2));

    $user = $this->createUser(['password' => Hash::make('first-password-123')]);
    resetTo($user->email, Password::broker()->createToken($user), 'second-password-123');

    $token = Password::broker()->createToken($user->fresh());

    foreach (['first-password-123', 'second-password-123'] as $password) {
        try {
            resetTo($user->email, $token, $password);
            $this->fail("A previous password [{$password}] was accepted.");
        } catch (ChangePasswordException $exception) {
            expect($exception->errors()['password'])->toBe([__('You used this password recently. Choose another one.')]);
        }
    }

    expect(Hash::check('second-password-123', $user->fresh()->password))->toBeTrue();

    resetTo($user->email, $token, 'third-password-123');

    expect(Hash::check('third-password-123', $user->fresh()->password))->toBeTrue()
        ->and(DB::table('guardian_password_histories')->count())->toBe(2);
});

test('a password that fails to save leaves no history', function () {
    Guardian::getCurrentOrDefaultFortress()->plugin(PasswordPolicyPlugin::make(history: 2));
    $user = $this->createUser(['password' => Hash::make('first-password-123')]);
    $token = Password::broker()->createToken($user);
    User::saving(fn () => throw new RuntimeException('The database went away.'));

    expect(fn () => resetTo($user->email, $token, 'second-password-123'))->toThrow(RuntimeException::class)
        ->and(DB::table('guardian_password_histories')->count())->toBe(0);
});

it('records nothing without a history', function () {
    $user = $this->createUser(['password' => Hash::make('first-password-123')]);

    resetTo($user->email, Password::broker()->createToken($user), 'first-password-123');

    expect(Hash::check('first-password-123', $user->fresh()->password))->toBeTrue()
        ->and(DB::table('guardian_password_histories')->count())->toBe(0);
});
