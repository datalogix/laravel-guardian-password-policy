<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Group;

#[Group('inertia')]
class ChangePasswordControllerTest extends InertiaTestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->inertia()->basic()->plugin(PasswordPolicyPlugin::make())->default()];
    }

    public function test_it_renders_the_page(): void
    {
        $this->actingAs($this->createUser(['password_change_required_at' => now()]));

        $this->assertPage($this->inertiaGet('/change-password'), 'Guardian/ChangePassword', [
            'logoutUrl' => url('/logout'),
            'reason' => null,
            'endpoints.submit' => url('/change-password'),
        ]);
    }

    public function test_it_tells_why_the_password_must_change(): void
    {
        $this->actingAs($this->createUser(['password_change_required_at' => now()]));
        PasswordPolicyPlugin::get()->rememberPasswordChangeReason('compromised');

        $this->assertPage($this->inertiaGet('/change-password'), 'Guardian/ChangePassword', ['reason' => 'compromised']);
    }

    public function test_it_sends_away_users_not_required_to_change_it(): void
    {
        $this->actingAs($this->createUser());

        $this->inertiaGet('/change-password')->assertRedirect(url('/'));
    }

    public function test_submit_changes_the_password(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);
        $this->actingAs($user)->withSession(['url.intended' => url('/dashboard')]);

        $this->inertiaPost('/change-password', [
            'password' => 'new-password-123',
            'password_confirmation' => 'new-password-123',
        ])->assertRedirect(url('/dashboard'))->assertSessionHas('status');

        $this->assertTrue(Hash::check('new-password-123', $user->fresh()->password));
        $this->assertNull($user->fresh()->password_change_required_at);
        $this->assertAuthenticatedAs($user);
    }

    public function test_submit_validates_the_new_password(): void
    {
        $this->actingAs($this->createUser(['password_change_required_at' => now()]));

        $this->inertiaPost('/change-password', [
            'password' => 'new-password-123',
            'password_confirmation' => 'other',
        ])->assertSessionHasErrors('password');
    }
}
