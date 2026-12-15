<?php

namespace Datalogix\GuardianPasswordPolicy\Http\Responses;

use Datalogix\Guardian\Support\Routing\Redirector;
use Datalogix\Guardian\Support\Status;
use Illuminate\Contracts\Support\Responsable;

class ChangePasswordResponse implements Responsable
{
    public function toResponse($request)
    {
        Status::flash('Your password has been changed.', 'success');

        return Redirector::redirectIntended();
    }
}
