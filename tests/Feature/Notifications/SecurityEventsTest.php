<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Notifications;

use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Registries\EventTypes;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;

test('the required password change is a security event off by default as the application causes it', function () {
    $event = PasswordPolicyAccountEvent::PasswordChangeRequired;

    expect(app(EventTypes::class)->accountEventFrom('password_change_required'))->toBe($event)
        ->and($event->isSecurityEvent())->toBeTrue()
        ->and($event->isNotifiedByDefault())->toBeFalse()
        ->and($event->isCausedByApplication())->toBeTrue()
        ->and($event->isRecoverableByPasswordReset())->toBeTrue()
        ->and($event->action([], Guardian::getCurrentOrDefaultFortress()))->toBeNull();
});

it('tells why when the password was compromised', function () {
    $event = PasswordPolicyAccountEvent::PasswordChangeRequired;

    expect($event->lines())->toBe(['You will choose a new password the next time you log in.'])
        ->and($event->lines(['reason' => 'compromised']))->toContain('Your password appeared in a data breach of another website, so others may know it.');
});
