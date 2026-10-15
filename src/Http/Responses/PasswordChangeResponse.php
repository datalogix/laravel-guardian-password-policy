<?php

namespace Datalogix\GuardianPasswordPolicy\Http\Responses;

use Datalogix\Guardian\Response\Notifier;
use Datalogix\Guardian\Response\Redirector;
use Illuminate\Contracts\Support\Responsable;

class PasswordChangeResponse implements Responsable
{
    public function toResponse($request)
    {
        Notifier::notify('Your password has been changed.', 'success');

        return Redirector::redirectIntended();
    }
}
