<?php

namespace Datalogix\GuardianPasswordPolicy\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Actions\Concerns\SavesNewPassword;
use Datalogix\Guardian\Actions\Contracts\HasValidationRules;
use Datalogix\Guardian\Exceptions\PasswordChangeException;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\NewPasswordRules;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordPolicyException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Database\Eloquent\Model;

/**
 * Only for a user required to change the password: it does not ask for the current one.
 */
class ChangePassword implements HasValidationRules
{
    use HasRateLimiter;
    use SavesNewPassword;

    public function __invoke(array $data = []): void
    {
        $auth = Guardian::auth();
        $user = $auth->user();

        if (! $user instanceof Model || ! PasswordPolicyPlugin::get()->requiresPasswordChange($user)) {
            throw PasswordPolicyException::notRequired();
        }

        $maxAttempts = PasswordPolicyPlugin::get()->getPasswordChangeFeature()->getMaxAttempts();
        $throttleKey = $this->throttleKey($auth->id(), includeIp: false);

        $this->reserveAttempt(
            $throttleKey,
            $maxAttempts,
            fn (int $seconds) => throw PasswordChangeException::rateLimited($seconds)
        );

        $this->saveNewPassword($user, (string) ($data['password'] ?? ''));
        PasswordPolicyPlugin::get()->forgetPasswordChangeReason();

        $this->clearRateLimiterIfThrottled($throttleKey, $maxAttempts);
    }

    public static function rules(): array
    {
        return [
            ...NewPasswordRules::get(),
        ];
    }
}
