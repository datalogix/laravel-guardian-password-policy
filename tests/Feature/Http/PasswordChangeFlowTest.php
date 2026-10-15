<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Http;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Http\Responses\PasswordChangeResponse;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

class PasswordChangeFlowTest extends TestCase
{
    protected function fortresses(): array
    {
        return [
            Fortress::make()
                ->basic()
                ->plugin(PasswordPolicyPlugin::make())
                ->authenticatedRoutes(fn () => Route::get('dashboard', fn () => 'dashboard')->name('dashboard')),
        ];
    }

    public function test_authenticated_routes_send_the_user_to_the_page(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);

        $this->actingAs($user)
            ->get('/dashboard')
            ->assertRedirect(url('/change-password'));

        $this->assertSame(url('/dashboard'), session('url.intended'));
    }

    public function test_json_requests_are_forbidden(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);

        $this->actingAs($user)
            ->getJson('/dashboard')
            ->assertForbidden()
            ->assertJsonPath('message', __('You must change your password before continuing.'));
    }

    public function test_users_not_required_to_change_it_go_through(): void
    {
        $this->actingAs($this->createUser())
            ->get('/dashboard')
            ->assertOk()
            ->assertSee('dashboard');
    }

    public function test_the_page_is_shown_to_users_required_to_change_it(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);

        $this->actingAs($user)->get('/change-password')->assertOk();
    }

    public function test_the_page_needs_a_signed_in_user(): void
    {
        $this->get('/change-password')->assertRedirect(url('/login'));
    }

    public function test_the_login_response_sends_the_user_to_the_page(): void
    {
        $this->actingAs($this->createUser(['password_change_required_at' => now()]));

        $response = (new LoginResponse)->toResponse(Request::create('/'));

        $this->assertSame(url('/change-password'), $response->getTargetUrl());
    }

    public function test_the_login_response_goes_on_when_no_change_is_required(): void
    {
        $this->actingAs($this->createUser());

        $response = (new LoginResponse)->toResponse(Request::create('/'));

        $this->assertNotSame(url('/change-password'), $response->getTargetUrl());
    }

    public function test_the_response_goes_back_to_the_intended_url(): void
    {
        session()->put('url.intended', url('/dashboard'));

        $response = (new PasswordChangeResponse)->toResponse(Request::create('/'));

        $this->assertSame(url('/dashboard'), $response->getTargetUrl());
        $this->assertSame(__('Your password has been changed.'), session('status'));
    }

    public function test_this_session_stays_signed_in_and_the_others_are_signed_out(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);
        $oldHash = Guardian::auth()->hashPasswordForCookie($user->password);

        $this->actingAs($user)->withSession(['password_hash_web' => $oldHash]);
        $this->get('/dashboard')->assertRedirect(url('/change-password'));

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
    }

    protected function withoutTheFeature(): array
    {
        return [
            Fortress::make()
                ->basic()
                ->authenticatedRoutes(fn () => Route::get('dashboard', fn () => 'dashboard')),
        ];
    }

    #[WithFortresses('withoutTheFeature')]
    public function test_without_the_feature_nothing_changes(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);

        $this->actingAs($user)->get('/dashboard')->assertOk();
        $this->get('/change-password')->assertNotFound();
    }
}
