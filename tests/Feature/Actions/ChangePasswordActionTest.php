<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Events\PasswordChanged;
use Datalogix\Guardian\Events\RevokingAccess;
use Datalogix\Guardian\Exceptions\PasswordChangeException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Exceptions\ChangePasswordException;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordPolicyPasswordConfirmationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Auth\Events\OtherDeviceLogout;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Validation\ValidationException;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())]);
});

function change(string $password = 'new-password-123', bool $confirmed = true): void
{
    if ($confirmed) {
        Guardian::markPasswordConfirmed();
    }

    app(ChangePassword::class)(['password' => $password, 'password_confirmation' => $password]);
}

test('a session not logged in with the password must confirm it', function () {
    // Like a session restored by remember me.
    $user = $this->createUser(['password' => Hash::make('current-password-123'), 'password_change_required_at' => now()]);
    $this->actingAs($user);

    expect(fn () => change(confirmed: false))->toThrow(function (PasswordPolicyPasswordConfirmationException $exception) {
        expect(array_keys($exception->errors()))->toBe(['password']);
    });

    expect(Hash::check('current-password-123', $user->fresh()->password))->toBeTrue();
});

test('logging in with the password does not ask for it again', function () {
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('current-password-123'), 'password_change_required_at' => now()]);
    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'current-password-123']);

    change(confirmed: false);

    expect(Hash::check('new-password-123', $user->fresh()->password))->toBeTrue()
        ->and(PasswordPolicyPlugin::get()->passwordChangeRequiredOnLogin($user))->toBeFalse();
});

test('a change required after logging in asks for the password', function () {
    $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('current-password-123')]);
    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'current-password-123']);
    PasswordPolicyPlugin::get()->requirePasswordChange(Guardian::user());

    expect(fn () => change(confirmed: false))->toThrow(PasswordPolicyPasswordConfirmationException::class);
});

it('changes the password and clears the requirement', function () {
    Event::fake([PasswordChanged::class, OtherDeviceLogout::class]);

    $user = $this->createUser(['password_change_required_at' => now(), 'remember_token' => 'old-token']);
    $this->actingAs($user);

    change();

    $user = $user->fresh();
    expect(Hash::check('new-password-123', $user->password))->toBeTrue()
        ->and($user->password_change_required_at)->toBeNull()
        ->and($user->remember_token)->not->toBe('old-token')
        ->and(PasswordPolicyPlugin::get()->requiresPasswordChange($user))->toBeFalse()
        ->and(Guardian::user()->getKey())->toBe($user->getKey());

    Event::assertDispatched(PasswordChanged::class, fn (PasswordChanged $event) => $event->user->is($user)
        && $event->fortress === Guardian::getCurrentOrDefaultFortress());
    Event::assertDispatched(OtherDeviceLogout::class);
});

test('plugins are told to end what they keep but this session', function () {
    Event::fake([RevokingAccess::class]);
    $user = $this->createUser(['password_change_required_at' => now()]);
    $this->actingAs($user);

    change();

    Event::assertDispatched(RevokingAccess::class, fn (RevokingAccess $event) => $event->user->is($user)
        && $event->fortress === Guardian::getCurrentOrDefaultFortress()
        && ! $event->everywhere);
});

test('this session keeps the new password hash', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);
    $this->actingAs($user);
    session()->put('password_hash_web', 'stale');

    change();

    expect(session('password_hash_web'))->toBe(Guardian::auth()->hashPasswordForCookie($user->fresh()->password));
});

it('rejects the current password', function () {
    $user = $this->createUser([
        'password' => Hash::make('current-password-123'),
        'password_change_required_at' => now(),
    ]);
    $this->actingAs($user);

    expect(fn () => change('current-password-123'))->toThrow(function (PasswordChangeException $exception) {
        expect($exception->errors()['password'])->toBe([__('The new password must be different from the current one.')]);
    });

    expect($user->fresh()->password_change_required_at)->not->toBeNull();
});

it('refuses a user not required to change it', function () {
    $user = $this->createUser(['password' => Hash::make('current-password-123')]);
    $this->actingAs($user);

    expect(fn () => change())->toThrow(function (ChangePasswordException $exception) {
        expect($exception->errors()['password'])->toBe([__('Your password does not need to be changed.')]);
    });

    expect(Hash::check('current-password-123', $user->fresh()->password))->toBeTrue();
});

it('refuses a guest', function () {
    expect(fn () => change())->toThrow(ChangePasswordException::class);
});

it('is rate limited per user', function () {
    $user = $this->createUser([
        'password' => Hash::make('current-password-123'),
        'password_change_required_at' => now(),
    ]);
    $this->actingAs($user);

    for ($i = 0; $i < 5; $i++) {
        try {
            change('current-password-123');
        } catch (PasswordChangeException) {
            //
        }
    }

    $this->expectRateLimited(PasswordChangeException::class);

    change();
});

it('works through require when without the column', function () {
    PasswordPolicyPlugin::get()->configure(requireWhen: fn ($user) => $user->name === 'Expired');

    $user = $this->createUser(['name' => 'Expired']);
    $user->offsetUnset('password_change_required_at');
    $this->actingAs($user);

    change();

    expect(Hash::check('new-password-123', $user->fresh()->password))->toBeTrue();
});

it('leaves the column alone without the column', function () {
    PasswordPolicyPlugin::get()->configure(requireWhen: fn ($user) => $user->name === 'Expired', column: false);

    $requiredAt = now()->subDay()->startOfSecond();
    $user = $this->createUser(['name' => 'Expired', 'password_change_required_at' => $requiredAt]);
    $this->actingAs($user);

    change();

    expect(Hash::check('new-password-123', $user->fresh()->password))->toBeTrue()
        ->and($user->fresh()->password_change_required_at)->toEqual($requiredAt);
});

test('a boolean column is cleared with false', function () {
    Schema::table('users', fn ($table) => $table->boolean('must_change_password')->default(false));
    config(['guardian-password-policy.columns.password_change_required_at' => 'must_change_password']);

    $user = $this->createUser(['must_change_password' => true])->fresh();
    $this->actingAs($user);

    change();

    expect((bool) $user->fresh()->must_change_password)->toBeFalse()
        ->and($user->fresh()->getAttributes()['must_change_password'])->not->toBeNull();
});

test('the rules ask for a confirmed new password', function () {
    $rules = ChangePassword::rules();

    expect($rules['password'])->toContain('confirmed')
        ->and($rules)->not->toHaveKey('current_password')
        ->and(fn () => validator(['password' => 'new-password-123', 'password_confirmation' => 'other'], $rules)->validate())->toThrow(ValidationException::class);
});

it('records the password change security event', function () {
    Event::fake([AccountEventRecorded::class]);

    $user = $this->createUser(['password_change_required_at' => now()]);
    $this->actingAs($user);

    change();

    Event::assertDispatchedTimes(AccountEventRecorded::class, 1);
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
        && $event->type === AccountEvent::PasswordChanged
        && $event->mailTo === null);
});

test('a user without an email changes it too', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);
    $user->offsetUnset('email');
    $this->actingAs($user);

    change();

    expect(Hash::check('new-password-123', $user->fresh()->password))->toBeTrue()
        ->and($user->fresh()->password_change_required_at)->toBeNull();
});

test('the history refuses a previous password', function () {
    PasswordPolicyPlugin::get()->configure(history: 2);

    $user = $this->createUser(['password' => Hash::make('first-password-123')]);
    $this->actingAs($user);

    foreach (['second-password-123', 'third-password-123'] as $password) {
        PasswordPolicyPlugin::get()->requirePasswordChange($user);
        change($password);
    }

    PasswordPolicyPlugin::get()->requirePasswordChange($user);

    expect(fn () => change('first-password-123'))->toThrow(function (ChangePasswordException $exception) {
        expect($exception->errors()['password'])->toBe([__('You used this password recently. Choose another one.')]);
    });

    expect(Hash::check('third-password-123', $user->fresh()->password))->toBeTrue();
});

test('the history keeps only the last passwords', function () {
    PasswordPolicyPlugin::get()->configure(history: 2);

    $user = $this->createUser(['password' => Hash::make('first-password-123')]);
    $this->actingAs($user);

    foreach (['second-password-123', 'third-password-123', 'fourth-password-123'] as $password) {
        PasswordPolicyPlugin::get()->requirePasswordChange($user);
        change($password);
    }

    expect(DB::table('guardian_password_histories')->count())->toBe(2);

    // The first one left the history: only the second and third are refused.
    PasswordPolicyPlugin::get()->requirePasswordChange($user);
    change('first-password-123');

    expect(Hash::check('first-password-123', $user->fresh()->password))->toBeTrue();
});

test('nothing is recorded without the history', function () {
    $user = $this->createUser(['password' => Hash::make('first-password-123'), 'password_change_required_at' => now()]);
    $this->actingAs($user);

    change();

    expect(DB::table('guardian_password_histories')->count())->toBe(0);
});

test('the history fails without its table', function () {
    PasswordPolicyPlugin::get()->configure(history: 2);
    Schema::drop('guardian_password_histories');

    $user = $this->createUser(['password' => Hash::make('current-password-123'), 'password_change_required_at' => now()]);
    $this->actingAs($user);

    expect(fn () => change())->toThrow(PasswordChangeConfigurationException::class, '[guardian_password_histories] table does not exist');

    expect(Hash::check('current-password-123', $user->fresh()->password))->toBeTrue();
});
