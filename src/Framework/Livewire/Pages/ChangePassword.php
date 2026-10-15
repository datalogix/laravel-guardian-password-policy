<?php

namespace Datalogix\GuardianPasswordPolicy\Framework\Livewire\Pages;

use Datalogix\Guardian\Framework\Livewire\Pages\Page;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Response\Redirector;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword as ChangePasswordAction;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Livewire\Attributes\Locked;

class ChangePassword extends Page
{
    public string $password = '';

    public string $password_confirmation = '';

    #[Locked]
    public ?string $reason = null;

    public function mount()
    {
        if (! PasswordPolicyPlugin::get()->requiresPasswordChange(Guardian::user())) {
            Redirector::redirectIntended();
        }

        $this->reason = PasswordPolicyPlugin::get()->getPasswordChangeReason();
    }

    public function submit()
    {
        return $this->forgettingSecrets(function () {
            $action = app(ChangePasswordAction::class);
            $data = $this->validate($action::rules());

            $action($data);

            return app(PasswordPolicyPlugin::get()->getPasswordChangeFeature()->getResponse());
        }, 'password', 'password_confirmation');
    }
}
