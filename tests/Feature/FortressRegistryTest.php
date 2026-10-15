<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\FortressRegistry;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;

class FortressRegistryTest extends TestCase
{
    public function test_validate_throws_when_nothing_can_require_a_password_change(): void
    {
        $registry = new FortressRegistry;
        $registry->register(Fortress::make()->id('default')->default()->plugin(PasswordPolicyPlugin::make(column: false)));

        $this->expectException(PasswordChangeConfigurationException::class);
        $this->expectExceptionMessage(PasswordChangeConfigurationException::nothingRequiresIt('default')->getMessage());

        $registry->validate();
    }

    public function test_validate_accepts_a_password_change_decided_by_require_when_alone(): void
    {
        $registry = new FortressRegistry;
        $registry->register(Fortress::make()->id('default')->default()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false)));

        $registry->validate();

        $this->addToAssertionCount(1);
    }
}
