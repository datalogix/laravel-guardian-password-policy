<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\MigratesPasswordChangedAt;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(MigratesPasswordChangedAt::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())]);
});

test('passwords do not expire by default', function () {
    expect(PasswordPolicyPlugin::get()->usesPasswordExpiry())->toBeFalse()
        ->and(PasswordPolicyPlugin::get()->passwordHasExpired($this->createUser(['password_changed_at' => now()->subYears(5)])))->toBeFalse();
});
