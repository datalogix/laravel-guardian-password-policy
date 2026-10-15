<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\ResetPassword;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordPolicyException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Fixtures\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use RuntimeException;

class ResetPasswordActionTest extends TestCase
{
    public function test_a_reset_counts_as_the_password_change_the_fortress_asked_for(): void
    {
        Guardian::getCurrentOrDefaultFortress()->plugin(PasswordPolicyPlugin::make());

        $user = $this->createUser();
        PasswordPolicyPlugin::get()->requirePasswordChange($user);

        app(ResetPassword::class)([
            'token' => Password::broker()->createToken($user),
            'login' => $user->email,
            'password' => 'NewPassword123!',
            'password_confirmation' => 'NewPassword123!',
        ]);

        $this->assertNull($user->fresh()->password_change_required_at);
        $this->assertFalse(PasswordPolicyPlugin::get()->requiresPasswordChange($user->fresh()));
    }

    protected function resetTo(string $email, string $token, string $password): void
    {
        app(ResetPassword::class)([
            'token' => $token,
            'login' => $email,
            'password' => $password,
            'password_confirmation' => $password,
        ]);
    }

    public function test_with_a_history_it_refuses_a_previous_password_and_keeps_the_token(): void
    {
        Guardian::getCurrentOrDefaultFortress()->plugin(PasswordPolicyPlugin::make(history: 2));

        $user = $this->createUser(['password' => Hash::make('first-password-123')]);
        $this->resetTo($user->email, Password::broker()->createToken($user), 'second-password-123');

        $token = Password::broker()->createToken($user->fresh());

        foreach (['first-password-123', 'second-password-123'] as $password) {
            try {
                $this->resetTo($user->email, $token, $password);
                $this->fail("A previous password [{$password}] was accepted.");
            } catch (PasswordPolicyException $exception) {
                $this->assertSame([__('You used this password recently. Choose another one.')], $exception->errors()['password']);
            }
        }

        $this->assertTrue(Hash::check('second-password-123', $user->fresh()->password));

        $this->resetTo($user->email, $token, 'third-password-123');

        $this->assertTrue(Hash::check('third-password-123', $user->fresh()->password));
        $this->assertSame(2, DB::table('password_histories')->count());
    }

    public function test_a_password_that_fails_to_save_leaves_no_history(): void
    {
        Guardian::getCurrentOrDefaultFortress()->plugin(PasswordPolicyPlugin::make(history: 2));
        $user = $this->createUser(['password' => Hash::make('first-password-123')]);
        $token = Password::broker()->createToken($user);
        User::saving(fn () => throw new RuntimeException('The database went away.'));

        try {
            $this->resetTo($user->email, $token, 'second-password-123');
            $this->fail('The password was saved.');
        } catch (RuntimeException) {
            // expected
        }

        $this->assertSame(0, DB::table('password_histories')->count());
    }

    public function test_without_a_history_it_records_nothing(): void
    {
        $user = $this->createUser(['password' => Hash::make('first-password-123')]);

        $this->resetTo($user->email, Password::broker()->createToken($user), 'first-password-123');

        $this->assertTrue(Hash::check('first-password-123', $user->fresh()->password));
        $this->assertSame(0, DB::table('password_histories')->count());
    }
}
