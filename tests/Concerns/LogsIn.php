<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Concerns;

use Datalogix\Guardian\Testing\Fixtures\User;

trait LogsIn
{
    protected function login(array $attributes = []): User
    {
        $user = $this->createUser(['email' => 'me@example.com', 'email_verified_at' => now(), ...$attributes]);
        $this->actingAs($user);

        return $user;
    }
}
