<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

/**
 * A password a plugin saves for a reason of its own, like accepting an invitation: the user chooses their first one.
 */
class PasswordSavedForAnotherReasonTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))];
    }

    public function test_choosing_the_first_password_clears_the_required_change(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);

        $attributes = Guardian::getCurrentOrDefaultFortress()->savingPasswordFor($user, 'chosen-password-123', 'invitation');

        $this->assertSame(['password_change_required_at' => null], $attributes);
    }

    public function test_the_history_neither_refuses_nor_keeps_the_password_it_replaces(): void
    {
        $user = $this->createUser(['password' => Hash::make('the-same-password-123')]);

        Guardian::getCurrentOrDefaultFortress()->savingPasswordFor($user, 'the-same-password-123', 'invitation');

        $this->assertSame(0, DB::table('password_histories')->count());
    }
}
