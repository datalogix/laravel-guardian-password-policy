<?php

namespace Datalogix\GuardianPasswordPolicy\Enums;

use Datalogix\Guardian\Contracts\SecurityEventType;
use Datalogix\Guardian\Enums\Concerns\HasSecurityEventDefaults;

enum PasswordPolicyAccountEvent: string implements SecurityEventType
{
    use HasSecurityEventDefaults;

    case PasswordChangeRequired = 'password_change_required';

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
            __('You will choose a new password the next time you log in.'),
        ];
    }

    /**
     * The application tells of what it does itself.
     */
    public function isNotifiedByDefault(): bool
    {
        return false;
    }

    public function isCausedByApplication(): bool
    {
        return true;
    }

    public function isRecoverableByPasswordReset(): bool
    {
        return true;
    }
}
