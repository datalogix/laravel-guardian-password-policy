<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\Event;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())]);
});

test('a required password change is recorded with its reason', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = $this->createUser();
    $fortress = Guardian::getCurrentOrDefaultFortress();

    $fortress->recordAccountEvent($user, PasswordPolicyAccountEvent::PasswordChangeRequired, ['reason' => 'compromised']);

    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->fortress === $fortress
        && $event->user->is($user)
        && $event->type === PasswordPolicyAccountEvent::PasswordChangeRequired
        && $event->details === ['reason' => 'compromised']);
});

test('a required password change is described with its reason', function () {
    $event = PasswordPolicyAccountEvent::PasswordChangeRequired;

    expect($event->describe(['reason' => 'compromised']))->toContain('data breach')
        ->and($event->describe())->toBe($event->label())
        ->and($event->isKeptByDefault())->toBeTrue()
        ->and($event->isFailure())->toBeFalse();
});
