<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Support\Facades\Event;

class AccountEventsTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())];
    }

    public function test_a_required_password_change_is_recorded_with_its_reason(): void
    {
        Event::fake([AccountEventRecorded::class]);
        $user = $this->createUser();
        $fortress = Guardian::getCurrentOrDefaultFortress();

        $fortress->recordAccountEvent($user, PasswordPolicyAccountEvent::PasswordChangeRequired, ['reason' => 'compromised']);

        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->fortress === $fortress
            && $event->user->is($user)
            && $event->event === PasswordPolicyAccountEvent::PasswordChangeRequired
            && $event->details === ['reason' => 'compromised']);
    }

    public function test_a_required_password_change_is_described_with_its_reason(): void
    {
        $this->assertStringContainsString('data breach', PasswordPolicyAccountEvent::PasswordChangeRequired->describe(['reason' => 'compromised']));
        $this->assertSame(PasswordPolicyAccountEvent::PasswordChangeRequired->label(), PasswordPolicyAccountEvent::PasswordChangeRequired->describe());
        $this->assertTrue(PasswordPolicyAccountEvent::PasswordChangeRequired->isKeptByDefault());
        $this->assertFalse(PasswordPolicyAccountEvent::PasswordChangeRequired->isFailure());
    }
}
