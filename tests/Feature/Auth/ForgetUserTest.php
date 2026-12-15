<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\KeepsOldPasswords;

uses(KeepsOldPasswords::class);

test('forgetting a user deletes the old passwords of the user only', function () {
    $user = $this->createUser();
    $other = $this->createUser();
    $this->keptAbout($user);
    $this->keptAbout($other);

    Guardian::forgetUser($user);

    expect($this->rowsOf($user))->toBe(0)
        ->and($this->rowsOf($other))->toBe(1);
});

test('deleting the user forgets its old passwords', function () {
    $user = $this->createUser();
    $this->keptAbout($user);

    $user->delete();

    expect($this->rowsOf($user))->toBe(0);
});
