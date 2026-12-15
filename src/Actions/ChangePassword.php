<?php

namespace Datalogix\GuardianPasswordPolicy\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Actions\Concerns\SavesNewPassword;
use Datalogix\Guardian\Exceptions\PasswordChangeException;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Security\NewPasswordRules;
use Datalogix\GuardianPasswordPolicy\Exceptions\ChangePasswordException;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordPolicyPasswordConfirmationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Database\Eloquent\Model;

/**
 * Only for a user required to change the password. It doesn't ask for the current one when this session's
 * login with it found the change required; otherwise, like in a session restored by remember me, the
 * password must have been confirmed recently.
 */
class ChangePassword
{
    use HasRateLimiter;
    use SavesNewPassword;

    /**
     * @param  array<string, mixed>  $data
     */
    public function __invoke(array $data = []): void
    {
        $auth = Guardian::auth();
        $user = $auth->user();
        $plugin = PasswordPolicyPlugin::get();

        if (! $user instanceof Model || ! $plugin->requiresPasswordChange($user)) {
            throw ChangePasswordException::notRequired();
        }

        if (! $plugin->passwordChangeRequiredOnLogin($user) && ! Guardian::passwordWasRecentlyConfirmed()) {
            throw PasswordPolicyPasswordConfirmationException::requiredForChangingPassword();
        }

        $maxAttempts = $plugin->getChangePasswordFeature()->getMaxAttempts();
        $throttleKey = $this->throttleKey($this->userKey($user), includeIp: false);

        $this->reserveAttempt(
            $throttleKey,
            $maxAttempts,
            fn (int $seconds): never => throw PasswordChangeException::rateLimited($seconds)
        );

        $this->saveNewPassword($user, (string) ($data['password'] ?? ''));
        $plugin->forgetPasswordChangeSession();

        $this->clearAttempts($throttleKey, $maxAttempts);
    }

    /**
     * @return array<string, mixed>
     */
    public static function rules(): array
    {
        return [
            ...NewPasswordRules::forForm(),
        ];
    }
}
