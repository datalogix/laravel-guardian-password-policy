<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Events\CollectingUserData;
use Illuminate\Support\Facades\Hash;

class DataExportTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))];
    }

    public function test_it_counts_the_previous_passwords_without_their_hashes(): void
    {
        $user = $this->createUser();
        app(PasswordHistory::class)->record($user, $old = Hash::make('old-password'), 3);

        event($collecting = new CollectingUserData(Guardian::getCurrentOrDefaultFortress(), $user));
        $data = $collecting->sections;

        $this->assertSame(1, $data['previous_passwords']);
        $this->assertStringNotContainsString($old, json_encode($data));
    }
}
