<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Events\CollectingUserData;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))]);
});

it('counts the previous passwords without their hashes', function () {
    $user = $this->createUser();
    app(PasswordHistory::class)->record($user, $old = Hash::make('old-password'), 3);

    event($collecting = new CollectingUserData(Guardian::getCurrentOrDefaultFortress(), $user));
    $data = $collecting->sections()['password-policy'];

    expect($data['previous_passwords'])->toBe(1)
        ->and(json_encode($data))->not->toContain($old);
});
