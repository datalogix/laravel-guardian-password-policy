<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Actions;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Events\PasswordChanged;
use Datalogix\Guardian\Exceptions\PasswordChangeException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordPolicyException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Auth\Events\OtherDeviceLogout;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Validation\ValidationException;

class ChangePasswordActionTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())];
    }

    protected function change(string $password = 'new-password-123'): void
    {
        app(ChangePassword::class)(['password' => $password, 'password_confirmation' => $password]);
    }

    public function test_it_changes_the_password_and_clears_the_requirement(): void
    {
        Event::fake([PasswordChanged::class, OtherDeviceLogout::class]);

        $user = $this->createUser(['password_change_required_at' => now(), 'remember_token' => 'old-token']);
        $this->actingAs($user);

        $this->change();

        $user = $user->fresh();
        $this->assertTrue(Hash::check('new-password-123', $user->password));
        $this->assertNull($user->password_change_required_at);
        $this->assertNotSame('old-token', $user->remember_token);
        $this->assertFalse(PasswordPolicyPlugin::get()->requiresPasswordChange($user));
        $this->assertSame($user->getKey(), Guardian::user()->getKey());

        Event::assertDispatched(PasswordChanged::class, fn (PasswordChanged $event) => $event->user->is($user)
            && $event->fortress === Guardian::getCurrentOrDefaultFortress());
        Event::assertDispatched(OtherDeviceLogout::class);
    }

    public function test_this_session_keeps_the_new_password_hash(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);
        $this->actingAs($user);
        session()->put('password_hash_web', 'stale');

        $this->change();

        $this->assertSame(
            Guardian::auth()->hashPasswordForCookie($user->fresh()->password),
            session('password_hash_web'),
        );
    }

    public function test_it_rejects_the_current_password(): void
    {
        $user = $this->createUser([
            'password' => Hash::make('current-password-123'),
            'password_change_required_at' => now(),
        ]);
        $this->actingAs($user);

        try {
            $this->change('current-password-123');
            $this->fail('The current password was accepted.');
        } catch (PasswordChangeException $exception) {
            $this->assertSame([__('The new password must be different from the current one.')], $exception->errors()['password']);
        }

        $this->assertNotNull($user->fresh()->password_change_required_at);
    }

    public function test_it_refuses_a_user_not_required_to_change_it(): void
    {
        $user = $this->createUser(['password' => Hash::make('current-password-123')]);
        $this->actingAs($user);

        try {
            $this->change();
            $this->fail('A user not required to change the password changed it.');
        } catch (PasswordPolicyException $exception) {
            $this->assertSame([__('Your password does not need to be changed.')], $exception->errors()['password']);
        }

        $this->assertTrue(Hash::check('current-password-123', $user->fresh()->password));
    }

    public function test_it_refuses_a_guest(): void
    {
        $this->expectException(PasswordPolicyException::class);

        $this->change();
    }

    public function test_it_is_rate_limited_per_user(): void
    {
        $user = $this->createUser([
            'password' => Hash::make('current-password-123'),
            'password_change_required_at' => now(),
        ]);
        $this->actingAs($user);

        for ($i = 0; $i < 5; $i++) {
            try {
                $this->change('current-password-123');
            } catch (PasswordChangeException) {
                //
            }
        }

        $this->expectRateLimitedBy(PasswordChangeException::class);

        $this->change();
    }

    public function test_it_works_through_require_when_without_the_column(): void
    {
        PasswordPolicyPlugin::get()->configure(requireWhen: fn ($user) => $user->name === 'Expired');

        $user = $this->createUser(['name' => 'Expired']);
        $user->offsetUnset('password_change_required_at');
        $this->actingAs($user);

        $this->change();

        $this->assertTrue(Hash::check('new-password-123', $user->fresh()->password));
    }

    public function test_without_the_column_it_leaves_the_column_alone(): void
    {
        PasswordPolicyPlugin::get()->configure(requireWhen: fn ($user) => $user->name === 'Expired', column: false);

        $requiredAt = now()->subDay()->startOfSecond();
        $user = $this->createUser(['name' => 'Expired', 'password_change_required_at' => $requiredAt]);
        $this->actingAs($user);

        $this->change();

        $this->assertTrue(Hash::check('new-password-123', $user->fresh()->password));
        $this->assertEquals($requiredAt, $user->fresh()->password_change_required_at);
    }

    public function test_a_boolean_column_is_cleared_with_false(): void
    {
        Schema::table('users', fn ($table) => $table->boolean('must_change_password')->default(false));
        config(['guardian-password-policy.column' => 'must_change_password']);

        $user = $this->createUser(['must_change_password' => true])->fresh();
        $this->actingAs($user);

        $this->change();

        $this->assertFalse((bool) $user->fresh()->must_change_password);
        $this->assertNotNull($user->fresh()->getAttributes()['must_change_password']);
    }

    public function test_the_rules_ask_for_a_confirmed_new_password(): void
    {
        $rules = ChangePassword::rules();

        $this->assertContains('confirmed', $rules['password']);
        $this->assertArrayNotHasKey('current_password', $rules);
        $this->expectException(ValidationException::class);

        validator(['password' => 'new-password-123', 'password_confirmation' => 'other'], $rules)->validate();
    }

    public function test_it_records_the_password_change_security_event(): void
    {
        Event::fake([AccountEventRecorded::class]);

        $user = $this->createUser(['password_change_required_at' => now()]);
        $this->actingAs($user);

        $this->change();

        Event::assertDispatchedTimes(AccountEventRecorded::class, 1);
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
            && $event->event === AccountEvent::PasswordChanged
            && $event->mailTo === null);
    }

    public function test_a_user_without_an_email_changes_it_too(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);
        $user->offsetUnset('email');
        $this->actingAs($user);

        $this->change();

        $this->assertTrue(Hash::check('new-password-123', $user->fresh()->password));
        $this->assertNull($user->fresh()->password_change_required_at);
    }

    public function test_the_history_refuses_a_previous_password(): void
    {
        PasswordPolicyPlugin::get()->configure(history: 2);

        $user = $this->createUser(['password' => Hash::make('first-password-123')]);
        $this->actingAs($user);

        foreach (['second-password-123', 'third-password-123'] as $password) {
            PasswordPolicyPlugin::get()->requirePasswordChange($user);
            $this->change($password);
        }

        PasswordPolicyPlugin::get()->requirePasswordChange($user);

        try {
            $this->change('first-password-123');
            $this->fail('A previous password was accepted.');
        } catch (PasswordPolicyException $exception) {
            $this->assertSame([__('You used this password recently. Choose another one.')], $exception->errors()['password']);
        }

        $this->assertTrue(Hash::check('third-password-123', $user->fresh()->password));
    }

    public function test_the_history_keeps_only_the_last_passwords(): void
    {
        PasswordPolicyPlugin::get()->configure(history: 2);

        $user = $this->createUser(['password' => Hash::make('first-password-123')]);
        $this->actingAs($user);

        foreach (['second-password-123', 'third-password-123', 'fourth-password-123'] as $password) {
            PasswordPolicyPlugin::get()->requirePasswordChange($user);
            $this->change($password);
        }

        $this->assertSame(2, DB::table('password_histories')->count());

        // The first one left the history: only the second and third are refused.
        PasswordPolicyPlugin::get()->requirePasswordChange($user);
        $this->change('first-password-123');

        $this->assertTrue(Hash::check('first-password-123', $user->fresh()->password));
    }

    public function test_without_the_history_nothing_is_recorded(): void
    {
        $user = $this->createUser(['password' => Hash::make('first-password-123'), 'password_change_required_at' => now()]);
        $this->actingAs($user);

        $this->change();

        $this->assertSame(0, DB::table('password_histories')->count());
    }

    public function test_the_history_fails_without_its_table(): void
    {
        PasswordPolicyPlugin::get()->configure(history: 2);
        Schema::drop('password_histories');

        $user = $this->createUser(['password' => Hash::make('current-password-123'), 'password_change_required_at' => now()]);
        $this->actingAs($user);

        try {
            $this->change();
            $this->fail('The password changed without the history table.');
        } catch (PasswordChangeConfigurationException $exception) {
            $this->assertStringContainsString('[password_histories] table does not exist', $exception->getMessage());
        }

        $this->assertTrue(Hash::check('current-password-123', $user->fresh()->password));
    }
}
