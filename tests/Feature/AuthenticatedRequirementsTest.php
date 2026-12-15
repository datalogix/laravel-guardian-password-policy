<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Http\Request;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->emailVerification(isRequired: false)->plugin(PasswordPolicyPlugin::make())]);
});

test('its requirement comes before the core ones', function () {
    expect(array_keys(Guardian::getDefaultFortress()->getAuthenticatedRequirements()))->toBe(['password-change', 'email-verification']);
});

test('a requirement can be placed before it', function () {
    $this->actingAs($this->createUser(['password_change_required_at' => now()]));
    Guardian::getDefaultFortress()->authenticatedRequirement('accept-terms', fn () => true, fn () => url('/terms'), before: 'password-change');

    expect(array_keys(Guardian::getDefaultFortress()->getAuthenticatedRequirements()))->toBe(['accept-terms', 'password-change', 'email-verification'])
        ->and((new LoginResponse)->toResponse(Request::create('/'))->getTargetUrl())->toBe(url('/terms'));
});
