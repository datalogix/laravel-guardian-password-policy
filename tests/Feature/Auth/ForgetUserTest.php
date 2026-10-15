<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

class ForgetUserTest extends TestCase
{
    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        if ($this->name() === 'test_the_config_turns_it_off') {
            $app['config']->set('guardian.forget_deleted_users', false);
        }
    }

    protected function keptAbout($user): void
    {
        app(PasswordHistory::class)->record($user, Hash::make('old-password'), 3);
    }

    protected function rowsOf($user): int
    {
        return DB::table('password_histories')->where('authenticatable_id', (string) $user->getKey())->count();
    }

    public function test_forget_user_deletes_the_old_passwords_of_the_user_only(): void
    {
        $user = $this->createUser();
        $other = $this->createUser();
        $this->keptAbout($user);
        $this->keptAbout($other);

        Guardian::forgetUser($user);

        $this->assertSame(0, $this->rowsOf($user));
        $this->assertSame(1, $this->rowsOf($other));
    }

    public function test_deleting_the_user_forgets_its_old_passwords(): void
    {
        $user = $this->createUser();
        $this->keptAbout($user);

        $user->delete();

        $this->assertSame(0, $this->rowsOf($user));
    }

    public function test_the_config_turns_it_off(): void
    {
        $user = $this->createUser();
        $this->keptAbout($user);

        $user->delete();

        $this->assertSame(1, $this->rowsOf($user));
    }
}
