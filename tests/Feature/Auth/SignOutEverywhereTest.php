<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Illuminate\Support\Facades\Event;

class SignOutEverywhereTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())];
    }

    public function test_it_can_require_a_new_password(): void
    {
        $user = $this->createUser(['remember_token' => 'old-token']);

        PasswordPolicyPlugin::get()->signOutEverywhere($user, requirePasswordChange: true);

        $this->assertNotNull($user->fresh()->password_change_required_at);
        $this->assertNotSame('old-token', $user->fresh()->remember_token);
    }

    public function test_without_requiring_it_the_password_is_kept(): void
    {
        $user = $this->createUser(['remember_token' => 'old-token']);

        PasswordPolicyPlugin::get()->signOutEverywhere($user);

        $this->assertNull($user->fresh()->password_change_required_at);
        $this->assertNotSame('old-token', $user->fresh()->remember_token);
    }

    public function test_each_step_is_recorded(): void
    {
        Event::fake([AccountEventRecorded::class]);
        $user = $this->createUser();

        PasswordPolicyPlugin::get()->signOutEverywhere($user, requirePasswordChange: true);
        PasswordPolicyPlugin::get()->requirePasswordChange($user);

        $this->assertSame(['password_change_required', 'signed_out_everywhere', 'password_change_required'], Event::dispatched(AccountEventRecorded::class)->map(fn (array $args) => $args[0]->event->value)->values()->all());
    }

    public function test_a_single_alert_tells_the_user_to_choose_a_new_password(): void
    {
        Event::fake([AccountEventRecorded::class]);
        $user = $this->createUser();

        PasswordPolicyPlugin::get()->signOutEverywhere($user, requirePasswordChange: true);

        $this->assertCount(1, $this->toldEvents());
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
            && $event->tellUser
            && $event->event === AccountEvent::SignedOutEverywhere
            && $event->details['notes'] === ['You will choose a new password the next time you sign in.']
            && in_array(__('You will choose a new password the next time you sign in.'), $event->event->lines($event->details), true));
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->event === PasswordPolicyAccountEvent::PasswordChangeRequired && ! $event->tellUser);

        PasswordPolicyPlugin::get()->requirePasswordChange($user);

        $this->assertCount(2, $this->toldEvents());
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
            && $event->tellUser
            && $event->event === PasswordPolicyAccountEvent::PasswordChangeRequired);
    }

    public function test_requiring_it_without_the_alert_only_keeps_it(): void
    {
        Event::fake([AccountEventRecorded::class]);

        PasswordPolicyPlugin::get()->requirePasswordChange($this->createUser(), alert: false);

        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->event === PasswordPolicyAccountEvent::PasswordChangeRequired);
        $this->assertCount(0, $this->toldEvents());
    }

    protected function toldEvents(): array
    {
        return Event::dispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->tellUser)->all();
    }

    protected function withoutColumn(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false))];
    }

    #[WithFortresses('withoutColumn')]
    public function test_without_the_column_nobody_is_signed_out(): void
    {
        $user = $this->createUser(['remember_token' => 'old-token']);

        try {
            PasswordPolicyPlugin::get()->signOutEverywhere($user, requirePasswordChange: true);
            $this->fail('The user was signed out without requiring the new password.');
        } catch (PasswordChangeConfigurationException) {
            // expected
        }

        $this->assertSame('old-token', $user->fresh()->remember_token);
    }
}
