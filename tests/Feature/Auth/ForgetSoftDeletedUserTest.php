<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Fixtures\SoftDeletingUser;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;

class ForgetSoftDeletedUserTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()];
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('auth.providers.users.model', SoftDeletingUser::class);
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::table('users', fn (Blueprint $table) => $table->softDeletes());
    }

    protected function userWithEverythingKept(): SoftDeletingUser
    {
        $user = SoftDeletingUser::create(['name' => 'Jane', 'email' => 'jane@example.com', 'password' => Hash::make('secret')]);
        app(PasswordHistory::class)->record($user, Hash::make('old-password'), 3);

        return $user;
    }

    protected function rowsIn(string $table): int
    {
        return DB::table($table)->count();
    }

    public function test_a_soft_deleted_user_loses_its_old_passwords_only(): void
    {
        $user = $this->userWithEverythingKept();

        $user->delete();

        $this->assertSame(0, $this->rowsIn('password_histories'));
    }

    public function test_a_force_deleted_user_is_forgotten(): void
    {
        $user = $this->userWithEverythingKept();

        $user->forceDelete();

        $this->assertSame(0, $this->rowsIn('password_histories'));
    }

    public function test_a_deletion_rolled_back_forgets_nothing(): void
    {
        $user = $this->userWithEverythingKept();

        DB::beginTransaction();
        $user->forceDelete();
        DB::rollBack();

        $this->assertSame(1, $this->rowsIn('password_histories'));
    }
}
