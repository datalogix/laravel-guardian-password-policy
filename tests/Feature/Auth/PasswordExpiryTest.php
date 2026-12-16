<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Actions\ResetPassword;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\LogsInWithAnExpiredPassword;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\MigratesPasswordChangedAt;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(MigratesPasswordChangedAt::class, LogsInWithAnExpiredPassword::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()
        ->authenticatedRoutes('dashboard', fn () => Route::get('dashboard', fn () => 'the dashboard'))
        ->plugin(PasswordPolicyPlugin::make(passwordExpireDays: 90))]);
});

beforeEach(function () {
    Notification::fake();
});

test('a password older than the days has expired', function () {
    $user = $this->createUser(['password_changed_at' => now()]);

    $this->travel(89)->days();
    expect(PasswordPolicyPlugin::get()->passwordHasExpired($user))->toBeFalse();

    $this->travel(2)->days();
    expect(PasswordPolicyPlugin::get()->passwordHasExpired($user))->toBeTrue();
});

test('logging in with an expired password requires a new one', function () {
    $user = $this->createExpiredUser();

    $this->loginWithTheCurrentPassword();

    expect(PasswordPolicyPlugin::get()->requiresPasswordChange($user))->toBeTrue();
    $this->get('/dashboard')->assertRedirect(url('/change-password'));
});

test('the login that found it expired keeps it in the column, without an account event', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = $this->createExpiredUser();

    $this->loginWithTheCurrentPassword();

    expect($user->fresh()->password_change_required_at)->not->toBeNull();
    Event::assertNotDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->type === PasswordPolicyAccountEvent::PasswordChangeRequired);
});

test('a browser remembered comes back to the page in a new session', function () {
    $user = $this->createExpiredUser();
    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'current-password'], remember: true);
    $user = $user->fresh();
    $recaller = Guardian::auth()->getRecallerName();

    // A new session, without the flag of the login: only the "remember me" cookie logs it back in.
    session()->flush();
    $this->app['auth']->forgetGuards();

    $this->withCookie($recaller, $user->getAuthIdentifier().'|'.$user->getRememberToken().'|'.$user->getAuthPassword())
        ->get('/dashboard')
        ->assertRedirect(url('/change-password'));

    expect(Guardian::auth()->viaRemember())->toBeTrue();
});

test('a login without the password does not require it', function () {
    // Like a provider or a link by e-mail: the user may never have known the password of the account.
    $user = $this->createExpiredUser();
    Guardian::auth()->login($user);

    expect(PasswordPolicyPlugin::get()->requiresPasswordChange($user))->toBeFalse();
    $this->get('/dashboard')->assertOk();
});

test('the page tells it expired', function () {
    $this->createExpiredUser();
    $this->loginWithTheCurrentPassword();

    $this->get('/dashboard')->assertRedirect(url('/change-password'));
    $this->get('/change-password')->assertSee('change-password expired');
    expect(PasswordPolicyPlugin::get()->getPasswordChangeReason())->toBe('expired');
})->group('livewire');

test('changing it starts the days again', function () {
    $user = $this->createExpiredUser();
    $this->loginWithTheCurrentPassword();

    app(ChangePassword::class)(['password' => 'A-new-safe-password-1', 'password_confirmation' => 'A-new-safe-password-1']);

    expect(Carbon::parse($user->fresh()->password_changed_at)->isToday())->toBeTrue()
        ->and(PasswordPolicyPlugin::get()->requiresPasswordChange($user->fresh()))->toBeFalse()
        ->and(PasswordPolicyPlugin::get()->getPasswordChangeReason())->toBeNull();
});

test('the users already there count from the migration', function () {
    Schema::table('users', fn ($table) => $table->dropColumn('password_changed_at'));
    $user = $this->createUser(['created_at' => now()->subYears(2)]);

    $this->runMigration(static::MIGRATION);

    expect(PasswordPolicyPlugin::get()->passwordHasExpired($user->fresh()))->toBeFalse();
    $this->travel(91)->days();
    expect(PasswordPolicyPlugin::get()->passwordHasExpired($user->fresh()))->toBeTrue();
});

test('a user made afterwards counts from its creation', function () {
    $user = $this->createUser();

    $this->travel(91)->days();

    expect(PasswordPolicyPlugin::get()->passwordHasExpired($user->fresh()))->toBeTrue();
});

test('a user saved without the model counts from its created at', function () {
    $user = $this->createUser();
    // Like a bulk insert, which no model event sees.
    DB::table('users')->where('id', $user->getKey())->update(['password_changed_at' => null, 'created_at' => now()->subDays(91)]);

    expect(PasswordPolicyPlugin::get()->passwordHasExpired($user->fresh()))->toBeTrue();
});

test('a user without a password has none to expire', function () {
    $user = $this->createUser(['password_changed_at' => now()->subYear()]);
    // Saved as is: the cast of the model would hash it.
    DB::table('users')->where('id', $user->getKey())->update(['password' => '']);
    $user = $user->fresh();

    expect(PasswordPolicyPlugin::get()->passwordHasExpired($user))->toBeFalse();
});

test('a reset starts the days again too', function () {
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('old-password'), 'password_changed_at' => now()->subDays(91)]);

    app(ResetPassword::class)([
        'token' => Password::broker()->createToken($user),
        'identifier' => 'jane@example.com',
        'password' => 'A-new-safe-password-1',
        'password_confirmation' => 'A-new-safe-password-1',
    ]);

    expect(Carbon::parse($user->fresh()->password_changed_at)->isToday())->toBeTrue();
});
