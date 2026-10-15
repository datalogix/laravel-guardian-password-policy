<?php

namespace Datalogix\GuardianPasswordPolicy\Framework\Inertia\Controllers;

use Datalogix\Guardian\Framework\Inertia\Controllers\PageController;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Response\Redirector;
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
            'logoutUrl' => Guardian::logoutUrl(),
            'reason' => PasswordPolicyPlugin::get()->getPasswordChangeReason(),
        ];
    }

    public function submit(Request $request)
    {
        $action = app(ChangePasswordAction::class);
        $data = $request->validate($action::rules());

        $action($data);

        return $this->respond(
            app(PasswordPolicyPlugin::get()->getPasswordChangeFeature()->getResponse()),
            $request,
        );
    }
}
