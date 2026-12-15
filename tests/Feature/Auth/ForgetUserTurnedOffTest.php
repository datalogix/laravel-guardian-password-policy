<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\GuardianPasswordPolicy\Tests\Concerns\KeepsOldPasswords;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(KeepsOldPasswords::class);

defineEnvironment(function ($app) {
    $app['config']->set('guardian.forget_deleted_users', false);
});

test('the config turns it off', function () {
    $user = $this->createUser();
    $this->keptAbout($user);

    $user->delete();

    expect($this->rowsOf($user))->toBe(1);
});
