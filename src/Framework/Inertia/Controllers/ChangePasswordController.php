<?php

namespace Datalogix\GuardianPasswordPolicy\Framework\Inertia\Controllers;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\Guardian\Framework\Inertia\Controllers\PageController;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Routing\Redirector;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword as ChangePasswordAction;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Http\Request;

class ChangePasswordController extends PageController
{
    protected static function page(): string
    {
        return 'change-password';
    }

    public function __invoke(Request $request)
    {
        if (! PasswordPolicyPlugin::get()->requiresPasswordChange(Guardian::user())) {
            return Redirector::redirectIntended();
        }

        return $this->render($request);
    }

    protected function props(Request $request): array
    {
        return [
            'logoutUrl' => Guardian::getLogoutUrl(),
            'reason' => PasswordPolicyPlugin::get()->getPasswordChangeReason(),
        ];
    }

    /**
     * @return mixed
     */
    public function submit(Request $request)
    {
        $action = app(ChangePasswordAction::class);
        $data = $request->validate($action::rules());

        try {
            $action($data);
        } catch (PasswordConfirmationException $exception) {
            return Guardian::redirectToPasswordConfirmation($exception, PasswordPolicyPlugin::get()->getChangePasswordUrl());
        }

        return $this->respond(
            PasswordPolicyPlugin::get()->getChangePasswordFeature()->makeResponse(),
            $request,
        );
    }
}
