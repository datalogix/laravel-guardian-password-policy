<?php

namespace Datalogix\GuardianPasswordPolicy\Exceptions;

use Datalogix\Guardian\Exceptions\ConfigurationException;

class PasswordChangeConfigurationException extends ConfigurationException
{
    public static function nothingRequiresIt(string $fortressId): self
    {
        return new self(
            "The fortress [{$fortressId}] uses `PasswordPolicyPlugin::make(column: false)` without `requireWhen` ".
            'or `passwordExpireDays`, so no user would ever be asked to change the password. Either keep the column, '.
            'pass `requireWhen` to decide who must change it, or `passwordExpireDays`.'
        );
    }

    public static function disabled(string $fortressId): self
    {
        return new self("The fortress [{$fortressId}] has no password change: call ->plugin(PasswordPolicyPlugin::make()) on it before requiring one.");
    }

    public static function columnDisabled(string $fortressId): self
    {
        return new self(
            "The fortress [{$fortressId}] does not use the password change column (`PasswordPolicyPlugin::make(column: false)`), so ".
            '`requirePasswordChange()` has nowhere to store it. Mark the user the way your `requireWhen` reads it.'
        );
    }

    public static function compromisedWithoutColumn(string $fortressId): self
    {
        return new self(
            "The fortress [{$fortressId}] uses `PasswordPolicyPlugin::make(requireWhenCompromised: true)` with ".
            '`column: false`: the change is required in that column, so the check would never run. Keep the column.'
        );
    }

    public static function historyTableMissing(string $table): self
    {
        return new self(
            "The password history is enabled (`PasswordPolicyPlugin::make(history: ...)`), but the [{$table}] table ".
            'does not exist. Run the migrations, or publish them with the guardian-migrations tag.'
        );
    }
}
