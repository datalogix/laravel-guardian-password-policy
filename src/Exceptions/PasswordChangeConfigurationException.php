<?php

namespace Datalogix\GuardianPasswordPolicy\Exceptions;

use Datalogix\Guardian\Exceptions\GuardianException;

class PasswordChangeConfigurationException extends GuardianException
{
    public static function nothingRequiresIt(string $fortressId): static
    {
        return new static(
            "The Fortress [{$fortressId}] enables `passwordChange(column: false)` without `requireWhen`, ".
            'so no user would ever be asked to change the password. Either keep the column or pass '.
            '`requireWhen` to decide who must change it.'
        );
    }

    public static function disabled(string $fortressId): static
    {
        return new static("The Fortress [{$fortressId}] has no password change: call ->plugin(PasswordPolicyPlugin::make()) on it before requiring one.");
    }

    public static function columnDisabled(string $fortressId): static
    {
        return new static(
            "The Fortress [{$fortressId}] does not use the password change column (`column: false`), so ".
            '`requirePasswordChange()` has nowhere to store it. Mark the user the way your `requireWhen` reads it.'
        );
    }

    public static function historyTableMissing(string $table): static
    {
        return new static(
            "The password history is enabled (`passwordChange(history: ...)`), but the [{$table}] table ".
            'does not exist. Run the migrations, or publish them with the guardian-migrations tag.'
        );
    }
}
