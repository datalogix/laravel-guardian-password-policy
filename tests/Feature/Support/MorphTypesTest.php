<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Fixtures\User;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

/**
 * An application that adds a morph map after the plugin kept rows under the class name.
 */
class MorphTypesTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(history: 3))];
    }

    protected function tearDown(): void
    {
        Relation::morphMap([], merge: false);

        parent::tearDown();
    }

    protected function aliasTheUser(): void
    {
        Relation::morphMap(['user' => User::class]);
    }

    public function test_new_rows_keep_the_morph_alias(): void
    {
        $this->aliasTheUser();
        $user = $this->createUser();

        app(PasswordHistory::class)->record($user, Hash::make('old-password'), 3);

        $this->assertSame('user', DB::table('password_histories')->value('authenticatable_type'));
    }

    public function test_rows_kept_under_the_class_name_still_count(): void
    {
        $user = $this->createUser();
        app(PasswordHistory::class)->record($user, Hash::make('old-password'), 3);

        $this->aliasTheUser();

        $this->assertTrue(app(PasswordHistory::class)->contains($user, 'old-password', 3));
    }
}
