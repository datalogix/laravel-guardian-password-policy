<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\MigratesPasswordChangedAt;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\TracksPasswordChanges;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(MigratesPasswordChangedAt::class, TracksPasswordChanges::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->default()->plugin(PasswordPolicyPlugin::make())]);
});

test('nothing is tracked without the expiry nor the history', function () {
    $user = $this->createUser(['password_changed_at' => now()->subDays(91)]);

    $user->update(['password' => 'A-new-safe-password-1']);

    expect($this->changedAt($user)->isSameDay(now()->subDays(91)))->toBeTrue()
        ->and(app(PasswordHistory::class)->count($user))->toBe(0);
});
