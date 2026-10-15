<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Concerns\MakesInertiaRequests;
use PHPUnit\Framework\Attributes\Group;

#[Group('inertia')]
abstract class InertiaTestCase extends TestCase
{
    use MakesInertiaRequests;

    protected function fortresses(): array
    {
        return [Fortress::make()->inertia()->product()->default()->plugin(PasswordPolicyPlugin::make())];
    }
}
