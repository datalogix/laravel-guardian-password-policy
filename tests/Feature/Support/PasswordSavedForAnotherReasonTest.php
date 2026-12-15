<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

// A password a plugin saves for a reason of its own, like accepting an invitation: the user chooses their first one.

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))]);
});

test('choosing the first password clears the required change', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);

    $attributes = Guardian::getCurrentOrDefaultFortress()->collectSavingPasswordAttributes($user, 'chosen-password-123', 'invitation');

    expect($attributes)->toBe(['password_change_required_at' => null]);
});

test('the history neither refuses nor keeps the password it replaces', function () {
    $user = $this->createUser(['password' => Hash::make('the-same-password-123')]);

    Guardian::getCurrentOrDefaultFortress()->collectSavingPasswordAttributes($user, 'the-same-password-123', 'invitation');
    $user->forceFill(['password' => Hash::make('the-same-password-123')])->save();

    expect(DB::table('guardian_password_histories')->count())->toBe(0);

    // Only for that save: the next change keeps the password it replaces.
    $user->forceFill(['password' => Hash::make('another-password-123')])->save();

    expect(DB::table('guardian_password_histories')->count())->toBe(1);
});
