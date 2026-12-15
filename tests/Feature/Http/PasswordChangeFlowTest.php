<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Http;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Http\Responses\ChangePasswordResponse;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()
            ->basic()
            ->plugin(PasswordPolicyPlugin::make())
            ->authenticatedRoutes('dashboard', fn () => Route::get('dashboard', fn () => 'dashboard')->name('dashboard')),
    ]);
});

test('authenticated routes send the user to the page', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);

    $this->actingAs($user)
        ->get('/dashboard')
        ->assertRedirect(url('/change-password'));

    expect(session('url.intended'))->toBe(url('/dashboard'));
});

test('json requests are forbidden', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);

    $this->actingAs($user)
        ->getJson('/dashboard')
        ->assertForbidden();
});

test('users not required to change it go through', function () {
    $this->actingAs($this->createUser())
        ->get('/dashboard')
        ->assertOk()
        ->assertSee('dashboard');
});

test('the page is shown to users required to change it', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);

    $this->actingAs($user)->get('/change-password')->assertOk();
});

test('the page needs a logged in user', function () {
    $this->get('/change-password')->assertRedirect(url('/login'));
});

test('the login response sends the user to the page', function () {
    $this->actingAs($this->createUser(['password_change_required_at' => now()]));

    $response = (new LoginResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->toBe(url('/change-password'));
});

test('the login response goes on when no change is required', function () {
    $this->actingAs($this->createUser());

    $response = (new LoginResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->not->toBe(url('/change-password'));
});

test('the response goes back to the intended url', function () {
    session()->put('url.intended', url('/dashboard'));

    $response = (new ChangePasswordResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->toBe(url('/dashboard'))
        ->and(session('status'))->toBe(__('Your password has been changed.'));
});

test('this session stays logged in and the others are logged out', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);
    $oldHash = Guardian::auth()->hashPasswordForCookie($user->password);

    $this->actingAs($user)->withSession(['password_hash_web' => $oldHash]);
    $this->get('/dashboard')->assertRedirect(url('/change-password'));
    Guardian::markPasswordConfirmed();

    app(ChangePassword::class)([
        'password' => 'new-password-123',
        'password_confirmation' => 'new-password-123',
    ]);

    $this->get('/dashboard')->assertOk();

    // Another device still holds the hash of the old password.
    $this->flushSession();
    $this->actingAs($user->fresh())->withSession(['password_hash_web' => $oldHash]);

    $this->get('/dashboard')->assertRedirect(url('/login'));
    $this->assertGuest();
});
