<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\Guardian\Response\Redirector;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Http\Request;

class SignedInRequirementsTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->emailVerification(isRequired: false)->plugin(PasswordPolicyPlugin::make())];
    }

    public function test_its_requirement_comes_before_the_core_ones(): void
    {
        $this->assertSame(
            ['password-change', 'email-verification'],
            array_keys(Guardian::getDefaultFortress()->getSignedInRequirements()),
        );
    }

    public function test_a_requirement_can_be_placed_before_it(): void
    {
        $this->actingAs($this->createUser(['password_change_required_at' => now()]));
        Guardian::getDefaultFortress()->signedInRequirement('accept-terms', fn () => true, fn () => Redirector::redirect('/terms'), before: 'password-change');

        $this->assertSame(['accept-terms', 'password-change', 'email-verification'], array_keys(Guardian::getDefaultFortress()->getSignedInRequirements()));
        $this->assertSame(url('/terms'), (new LoginResponse)->toResponse(Request::create('/'))->getTargetUrl());
    }
}
