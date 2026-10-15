<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Support\Facades\Hash;

class PasswordHistoryTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 1)), Fortress::make()->admin()->plugin(PasswordPolicyPlugin::make(history: 3))];
    }

    public function test_a_fortress_keeping_fewer_does_not_trim_those_another_one_checks(): void
    {
        $user = $this->createUser();
        $history = app(PasswordHistory::class);

        foreach (['first', 'second', 'third'] as $password) {
            $history->record($user, Hash::make($password), 1);
        }

        $this->assertSame(3, $history->count($user));
        $this->assertTrue($history->contains($user, 'first', 3));
    }
}
