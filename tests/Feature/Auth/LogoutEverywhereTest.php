<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\Event;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())]);
});

function toldEvents(): array
{
    return Event::dispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->notifyUser)->all();
}

it('can require a new password', function () {
    $user = $this->createUser(['remember_token' => 'old-token']);

    PasswordPolicyPlugin::get()->logoutEverywhere($user, requirePasswordChange: true);

    expect($user->fresh()->password_change_required_at)->not->toBeNull()
        ->and($user->fresh()->remember_token)->not->toBe('old-token');
});

test('without requiring it the password is kept', function () {
    $user = $this->createUser(['remember_token' => 'old-token']);

    PasswordPolicyPlugin::get()->logoutEverywhere($user);

    expect($user->fresh()->password_change_required_at)->toBeNull()
        ->and($user->fresh()->remember_token)->not->toBe('old-token');
});

test('each step is recorded', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = $this->createUser();

    PasswordPolicyPlugin::get()->logoutEverywhere($user, requirePasswordChange: true);
    PasswordPolicyPlugin::get()->requirePasswordChange($user);

    expect(Event::dispatched(AccountEventRecorded::class)->map(fn (array $args) => $args[0]->type->value)->values()->all())
        ->toBe(['password_change_required', 'logged_out_everywhere', 'password_change_required']);
});

test('a single alert tells the user to choose a new password', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = $this->createUser();

    PasswordPolicyPlugin::get()->logoutEverywhere($user, requirePasswordChange: true);

    expect(toldEvents())->toHaveCount(1);
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
        && $event->notifyUser
        && $event->type === AccountEvent::LoggedOutEverywhere
        && $event->details['notes'] === ['You will choose a new password the next time you log in.']
        && in_array(__('You will choose a new password the next time you log in.'), $event->type->lines($event->details), true));
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->type === PasswordPolicyAccountEvent::PasswordChangeRequired && ! $event->notifyUser);

    PasswordPolicyPlugin::get()->requirePasswordChange($user);

    expect(toldEvents())->toHaveCount(2);
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
        && $event->notifyUser
        && $event->type === PasswordPolicyAccountEvent::PasswordChangeRequired);
});

test('requiring it without the alert only keeps it', function () {
    Event::fake([AccountEventRecorded::class]);

    PasswordPolicyPlugin::get()->requirePasswordChange($this->createUser(), alert: false);

    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->type === PasswordPolicyAccountEvent::PasswordChangeRequired);
    expect(toldEvents())->toHaveCount(0);
});
