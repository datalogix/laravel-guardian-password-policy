<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Unit\Exceptions;

use Datalogix\Guardian\Exceptions\GuardianException;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use PHPUnit\Framework\TestCase;

class ConfigurationExceptionsTest extends TestCase
{
    public function test_password_change_configuration_exceptions(): void
    {
        $nothing = PasswordChangeConfigurationException::nothingRequiresIt('default');
        $disabled = PasswordChangeConfigurationException::columnDisabled('default');

        $this->assertInstanceOf(GuardianException::class, $nothing);
        $this->assertStringContainsString('[default]', $nothing->getMessage());
        $this->assertStringContainsString('requireWhen', $nothing->getMessage());
        $this->assertStringContainsString('column: false', $disabled->getMessage());
    }
}
