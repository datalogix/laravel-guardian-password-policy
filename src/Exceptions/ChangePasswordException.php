<?php

namespace Datalogix\GuardianPasswordPolicy\Exceptions;

use Illuminate\Validation\ValidationException;

class ChangePasswordException extends ValidationException
{
    public static function notRequired(): static
    {
        return static::withMessages([
            'password' => [__('Your password does not need to be changed.')],
        ]);
    }

    public static function recentlyUsed(): static
    {
        return static::withMessages([
            'password' => [__('You used this password recently. Choose another one.')],
        ]);
    }
}
