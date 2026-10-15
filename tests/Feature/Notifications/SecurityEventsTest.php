<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Notifications;

use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\EventTypes;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;

class SecurityEventsTest extends TestCase
{
    public function test_the_required_password_change_is_a_security_event_off_by_default_as_the_application_causes_it(): void
    {
        $event = PasswordPolicyAccountEvent::PasswordChangeRequired;

        $this->assertSame($event, app(EventTypes::class)->accountEventFrom('password_change_required'));
        $this->assertTrue($event->isSecurityEvent());
        $this->assertFalse($event->isSentByDefault());
        $this->assertTrue($event->isCausedByTheApplication());
        $this->assertTrue($event->isUndoneByResettingThePassword());
        $this->assertNull($event->action([], Guardian::getCurrentOrDefaultFortress()));
    }

    public function test_it_tells_why_when_the_password_was_compromised(): void
    {
        $event = PasswordPolicyAccountEvent::PasswordChangeRequired;

        $this->assertSame(['You will choose a new password the next time you sign in.'], $event->lines());
        $this->assertContains('Your password appeared in a data breach of another website, so others may know it.', $event->lines(['reason' => 'compromised']));
    }
}
