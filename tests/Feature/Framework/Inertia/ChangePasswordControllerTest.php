<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->plugin(PasswordPolicyPlugin::make())->default()]);
});

it('renders the page', function () {
    $this->actingAs($this->createUser(['password_change_required_at' => now()]));

    $this->assertInertiaPage($this->inertiaGet('/change-password'), 'Guardian/ChangePassword', [
        'logoutUrl' => url('/logout'),
        'reason' => null,
        'endpoints.submit' => url('/change-password'),
    ]);
});

it('tells why the password must change', function () {
    $this->actingAs($this->createUser(['password_change_required_at' => now()]));
    PasswordPolicyPlugin::get()->rememberPasswordChangeReason('compromised');

    $this->assertInertiaPage($this->inertiaGet('/change-password'), 'Guardian/ChangePassword', ['reason' => 'compromised']);
});

it('sends away users not required to change it', function () {
    $this->actingAs($this->createUser());

    $this->inertiaGet('/change-password')->assertRedirect(url('/'));
});

test('submit changes the password', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);
    $this->actingAs($user)->withSession(['url.intended' => url('/dashboard')]);
    Guardian::markPasswordConfirmed();

    $this->inertiaPost('/change-password', [
        'password' => 'new-password-123',
        'password_confirmation' => 'new-password-123',
    ])->assertRedirect(url('/dashboard'))->assertSessionHas('status');

    expect(Hash::check('new-password-123', $user->fresh()->password))->toBeTrue()
        ->and($user->fresh()->password_change_required_at)->toBeNull();
    $this->assertAuthenticatedAs($user);
});

test('submit sends to confirm the password first and back', function () {
    $user = $this->createUser(['password' => Hash::make('current-password-123'), 'password_change_required_at' => now()]);
    $this->actingAs($user);

    $this->inertiaPost('/change-password', [
        'password' => 'new-password-123',
        'password_confirmation' => 'new-password-123',
    ])->assertRedirect(url('/confirm-password'))->assertSessionHas('url.intended', url('/change-password'));

    expect(Hash::check('current-password-123', $user->fresh()->password))->toBeTrue();
});

test('submit validates the new password', function () {
    $this->actingAs($this->createUser(['password_change_required_at' => now()]));

    $this->inertiaPost('/change-password', [
        'password' => 'new-password-123',
        'password_confirmation' => 'other',
    ])->assertSessionHasErrors('password');
});
