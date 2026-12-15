<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Concerns;

use Datalogix\Guardian\Actions\ResetPassword;
use Datalogix\Guardian\Testing\Fixtures\User;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Password;

trait TracksPasswordChanges
{
    protected function changedAt(User $user): ?Carbon
    {
        $value = $user->fresh()->password_changed_at;

        return $value === null ? null : Carbon::parse($value);
    }

    protected function resetPassword(User $user, string $password): void
    {
        app(ResetPassword::class)([
            'token' => Password::broker()->createToken($user),
            'identifier' => $user->email,
            'password' => $password,
            'password_confirmation' => $password,
        ]);
    }
}
