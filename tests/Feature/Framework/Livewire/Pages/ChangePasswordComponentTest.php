<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Framework\Livewire\Pages\Login;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Framework\Livewire\Pages\ChangePassword;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())]);
});

it('renders for users required to change the password', function () {
    $this->actingAs($this->createUser(['password_change_required_at' => now()]));

    Livewire::test(ChangePassword::class)->assertOk()->assertNoRedirect();
});

it('sends away users not required to change it', function () {
    $this->actingAs($this->createUser());

    Livewire::test(ChangePassword::class)->assertRedirect(url('/'));
});

test('submit changes the password and forgets it', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    session()->put('url.intended', url('/dashboard'));

    Livewire::test(ChangePassword::class)
        ->set('password', 'new-password-123')
        ->set('password_confirmation', 'new-password-123')
        ->call('submit')
        ->assertHasNoErrors()
        ->assertRedirect(url('/dashboard'))
        ->assertSet('password', '')
        ->assertSet('password_confirmation', '');

    expect(Hash::check('new-password-123', $user->fresh()->password))->toBeTrue()
        ->and($user->fresh()->password_change_required_at)->toBeNull();
});

test('submit sends to confirm the password first and back', function () {
    $user = $this->createUser(['password' => Hash::make('current-password-123'), 'password_change_required_at' => now()]);
    $this->actingAs($user);

    Livewire::test(ChangePassword::class)
        ->set('password', 'new-password-123')
        ->set('password_confirmation', 'new-password-123')
        ->call('submit')
        ->assertRedirect(url('/confirm-password'));

    expect(session('url.intended'))->toBe(url('/change-password'))
        ->and(Hash::check('current-password-123', $user->fresh()->password))->toBeTrue();
});

test('submit validates the confirmation', function () {
    $this->actingAs($this->createUser(['password_change_required_at' => now()]));

    Livewire::test(ChangePassword::class)
        ->set('password', 'new-password-123')
        ->set('password_confirmation', 'something-else')
        ->call('submit')
        ->assertHasErrors('password')
        ->assertSet('password', '');
});

test('submit rejects the current password', function () {
    $this->actingAs($this->createUser([
        'password' => Hash::make('current-password-123'),
        'password_change_required_at' => now(),
    ]));
    Guardian::markPasswordConfirmed();

    Livewire::test(ChangePassword::class)
        ->set('password', 'current-password-123')
        ->set('password_confirmation', 'current-password-123')
        ->call('submit')
        ->assertHasErrors('password');
});

test('logging in sends the user to the page', function () {
    $this->createUser([
        'email' => 'change@example.com',
        'password' => Hash::make('current-password-123'),
        'password_change_required_at' => now(),
    ]);

    Livewire::test(Login::class)
        ->set('identifier', 'change@example.com')
        ->set('password', 'current-password-123')
        ->call('submit')
        ->assertRedirect(url('/change-password'));

    $this->assertAuthenticated();
});
