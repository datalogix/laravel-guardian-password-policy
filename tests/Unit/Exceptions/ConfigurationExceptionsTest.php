<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Unit\Exceptions;

use Datalogix\Guardian\Exceptions\GuardianException;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;

test('the password change configuration exceptions', function () {
    $nothing = PasswordChangeConfigurationException::nothingRequiresIt('default');
    $disabled = PasswordChangeConfigurationException::columnDisabled('default');

    expect($nothing)->toBeInstanceOf(GuardianException::class)
        ->and($nothing->getMessage())->toContain('[default]', 'requireWhen', 'PasswordPolicyPlugin::make(', 'passwordExpireDays')
        ->and($disabled->getMessage())->toContain('column: false')
        ->and(PasswordChangeConfigurationException::historyTableMissing('guardian_password_histories')->getMessage())->toContain('PasswordPolicyPlugin::make(history:')
        ->and(PasswordChangeConfigurationException::compromisedWithoutColumn('default')->getMessage())->toContain('requireWhenCompromised');
});
