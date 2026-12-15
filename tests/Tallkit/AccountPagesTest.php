<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Tallkit;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\LogsIn;
use Illuminate\Support\Facades\Notification;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsIn::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->product()->default()
            ->emailVerification(isRequired: false)
            ->plugin(PasswordPolicyPlugin::make()),
    ]);
});

beforeEach(function () {
    Notification::fake();
});

test('a forced password change', function () {
    $this->login(['password_change_required_at' => now()]);

    $this->assertRendersInBothLanguages(fn () => $this->get('/change-password'), [
        'Change your password',
        'You need to choose a new password before continuing.',
        'New password',
        'Confirm new password',
        'Change password',
        'Log out',
    ]);
});

test('an expired password', function () {
    $this->login(['password_change_required_at' => now()]);
    PasswordPolicyPlugin::get()->rememberPasswordChangeReason('expired');

    $this->assertRendersInBothLanguages(fn () => $this->get('/change-password'), [
        'Your password expired. Choose a new one to continue.',
    ]);
});

test('a forced password change after a breach', function () {
    $this->login(['password_change_required_at' => now()]);
    PasswordPolicyPlugin::get()->rememberPasswordChangeReason('compromised');

    $this->assertRendersInBothLanguages(fn () => $this->get('/change-password'), [
        'Your password appeared in a data breach of another website. Choose a new one to continue.',
    ]);
});

test('the slots are placed like those of the inertia pages', function () {
    $this->login(['password_change_required_at' => now()]);

    Guardian::getCurrentOrDefaultFortress()
        ->slot('change-password.before', 'before', livewire: fn () => '<p>slot: before</p>')
        ->slot('change-password.after', 'after', livewire: fn () => '<p>slot: after</p>');

    $this->get('/change-password')->assertOk()->assertSeeInOrder([
        'You need to choose a new password before continuing.',
        'slot: before',
        'name="password"',
        'slot: after',
        'href="'.url('/logout').'"',
    ], false);
});
