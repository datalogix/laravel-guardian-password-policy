<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Exceptions\PasswordConfirmationConfigurationException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\FortressRegistry;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Throwable;

test('validate throws when nothing can require a password change', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->plugin(PasswordPolicyPlugin::make(column: false)));

    expect(fn () => $registry->validate())
        ->toThrow(PasswordChangeConfigurationException::class, PasswordChangeConfigurationException::nothingRequiresIt('default')->getMessage());
});

test('validate throws when compromised passwords have no column to require it in', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false, requireWhenCompromised: true)));

    expect(fn () => $registry->validate())
        ->toThrow(PasswordChangeConfigurationException::class, PasswordChangeConfigurationException::compromisedWithoutColumn('default')->getMessage());
});

test('validate accepts a password change decided by require when alone', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->passwordConfirmation()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false)));

    expect(fn () => $registry->validate())->not->toThrow(Throwable::class);
});

test('validate throws without the password confirmation', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->plugin(PasswordPolicyPlugin::make()));

    expect(fn () => $registry->validate())
        ->toThrow(PasswordConfirmationConfigurationException::class, PasswordConfirmationConfigurationException::missing('default', 'changePassword')->getMessage());
});

test('validate accepts no password confirmation when the page is off', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->plugin(PasswordPolicyPlugin::make(changePassword: false)));

    expect(fn () => $registry->validate())->not->toThrow(Throwable::class);
});
