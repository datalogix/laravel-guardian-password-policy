<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

// An application that adds a morph map after the plugin kept rows under the class name.

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))]);
});

afterEach(function () {
    Relation::morphMap([], merge: false);
});

function aliasTheUser(): void
{
    Relation::morphMap(['user' => User::class]);
}

test('new rows keep the morph alias', function () {
    aliasTheUser();
    $user = $this->createUser();

    app(PasswordHistory::class)->record($user, Hash::make('old-password'), 3);

    expect(DB::table('guardian_password_histories')->value('authenticatable_type'))->toBe('user');
});

test('rows kept under the class name still count', function () {
    $user = $this->createUser();
    app(PasswordHistory::class)->record($user, Hash::make('old-password'), 3);

    aliasTheUser();

    expect(app(PasswordHistory::class)->contains($user, 'old-password', 3))->toBeTrue();
});
