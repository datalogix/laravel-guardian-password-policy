<?php

namespace Datalogix\GuardianPasswordPolicy\Exceptions;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;

class PasswordPolicyPasswordConfirmationException extends PasswordConfirmationException
{
    public static function requiredForChangingPassword(): static
    {
        return static::withMessages([
            'password' => [__('Please confirm your password before changing it.')],
        ]);
    }
}
