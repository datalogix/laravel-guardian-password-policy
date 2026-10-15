<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Framework\Livewire\Pages\Login;
use Datalogix\GuardianPasswordPolicy\Framework\Livewire\Pages\ChangePassword;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Group;

#[Group('livewire')]
class ChangePasswordComponentTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())];
    }

    public function test_it_renders_for_users_required_to_change_the_password(): void
    {
        $this->actingAs($this->createUser(['password_change_required_at' => now()]));

        Livewire::test(ChangePassword::class)->assertOk()->assertNoRedirect();
    }

    public function test_it_sends_away_users_not_required_to_change_it(): void
    {
        $this->actingAs($this->createUser());

        Livewire::test(ChangePassword::class)->assertRedirect(url('/'));
    }

    public function test_submit_changes_the_password_and_forgets_it(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);
        $this->actingAs($user);
        session()->put('url.intended', url('/dashboard'));

        Livewire::test(ChangePassword::class)
            ->set('password', 'new-password-123')
            ->set('password_confirmation', 'new-password-123')
            ->call('submit')
            ->assertHasNoErrors()
            ->assertRedirect(url('/dashboard'))
            ->assertSet('password', '')
            ->assertSet('password_confirmation', '');

        $this->assertTrue(Hash::check('new-password-123', $user->fresh()->password));
        $this->assertNull($user->fresh()->password_change_required_at);
    }

    public function test_submit_validates_the_confirmation(): void
    {
        $this->actingAs($this->createUser(['password_change_required_at' => now()]));

        Livewire::test(ChangePassword::class)
            ->set('password', 'new-password-123')
            ->set('password_confirmation', 'something-else')
            ->call('submit')
            ->assertHasErrors('password')
            ->assertSet('password', '');
    }

    public function test_submit_rejects_the_current_password(): void
    {
        $this->actingAs($this->createUser([
            'password' => Hash::make('current-password-123'),
            'password_change_required_at' => now(),
        ]));

        Livewire::test(ChangePassword::class)
            ->set('password', 'current-password-123')
            ->set('password_confirmation', 'current-password-123')
            ->call('submit')
            ->assertHasErrors('password');
    }

    public function test_signing_in_sends_the_user_to_the_page(): void
    {
        $this->createUser([
            'email' => 'change@example.com',
            'password' => Hash::make('current-password-123'),
            'password_change_required_at' => now(),
        ]);

        Livewire::test(Login::class)
            ->set('login', 'change@example.com')
            ->set('password', 'current-password-123')
            ->call('submit')
            ->assertRedirect(url('/change-password'));

        $this->assertAuthenticated();
    }
}
