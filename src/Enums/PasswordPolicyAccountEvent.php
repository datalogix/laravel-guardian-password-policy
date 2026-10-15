<?php

namespace Datalogix\GuardianPasswordPolicy\Enums;

use Datalogix\Guardian\Contracts\SecurityEventType;
use Datalogix\Guardian\Fortress;

enum PasswordPolicyAccountEvent: string implements SecurityEventType
{
    case PasswordChangeRequired = 'password_change_required';

    public function isKeptByDefault(): bool
    {
        return true;
    }

    public function isFailure(): bool
    {
        return false;
    }

    public function describe(array $details = []): string
    {
        return ($details['reason'] ?? null) === 'compromised'
            ? __('A new password was required: the password appeared in a data breach')
            : $this->label();
    }

    public function isSecurityEvent(): bool
    {
        return true;
    }

    public function label(): string
    {
        return __('A new password is required for your account');
    }

    public function lines(array $details = []): array
    {
        return [
            ...(($details['reason'] ?? null) === 'compromised' ? [__('Your password appeared in a data breach of another website, so others may know it.')] : []),
            __('You will choose a new password the next time you sign in.'),
        ];
    }

    /**
     * The application tells of what it does itself.
     */
    public function isSentByDefault(): bool
    {
        return false;
    }

    public function isCausedByTheApplication(): bool
    {
        return true;
    }

    public function isUndoneByResettingThePassword(): bool
    {
        return true;
    }

    public function action(array $details, Fortress $fortress): ?array
    {
        return null;
    }
}
