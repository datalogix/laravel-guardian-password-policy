<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Concerns;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Testing\Fixtures\User;
use Illuminate\Support\Facades\Hash;

trait LogsInWithAnExpiredPassword
{
    protected function loginWithTheCurrentPassword(): void
    {
        app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'current-password']);
    }

    protected function createExpiredUser(): User
    {
        return $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('current-password'), 'password_changed_at' => now()->subDays(91)]);
    }
}
