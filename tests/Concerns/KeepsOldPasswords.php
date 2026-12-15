<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Concerns;

use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

trait KeepsOldPasswords
{
    protected function keptAbout($user): void
    {
        app(PasswordHistory::class)->record($user, Hash::make('old-password'), 3);
    }

    protected function rowsOf($user): int
    {
        return DB::table('guardian_password_histories')->where('authenticatable_id', (string) $user->getKey())->count();
    }
}
