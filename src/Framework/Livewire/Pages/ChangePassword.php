<?php

namespace Datalogix\GuardianPasswordPolicy\Framework\Livewire\Pages;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\Guardian\Framework\Livewire\Pages\Page;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Routing\Redirector;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword as ChangePasswordAction;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Livewire\Attributes\Locked;

class ChangePassword extends Page
{
    public string $password = '';

    public string $password_confirmation = '';

    #[Locked]
    public ?string $reason = null;

    /**
     * @return void
     */
    public function mount()
    {
        if (! PasswordPolicyPlugin::get()->requiresPasswordChange(Guardian::user())) {
            Redirector::redirectIntended();
        }

        $this->reason = PasswordPolicyPlugin::get()->getPasswordChangeReason();
    }

    /**
     * @return mixed
     */
    public function submit()
    {
        return $this->forgettingSecrets(function () {
            $action = app(ChangePasswordAction::class);
            $data = $this->validate($action::rules());

            try {
                $action($data);
            } catch (PasswordConfirmationException $exception) {
                return Guardian::redirectToPasswordConfirmation($exception, PasswordPolicyPlugin::get()->getChangePasswordUrl());
            }

            return PasswordPolicyPlugin::get()->getChangePasswordFeature()->makeResponse();
        }, 'password', 'password_confirmation');
    }
}
