<?php

namespace Datalogix\GuardianPasswordPolicy\Http\Middleware;

use Closure;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;
use Symfony\Component\HttpFoundation\Response;

class RedirectIfPasswordChangeRequired
{
    public function handle(Request $request, Closure $next): Response
    {
        // Also a persistent middleware of Livewire: it runs for the fortresses without the plugin too.
        if (! Guardian::getCurrentOrDefaultFortress()->hasPlugin(PasswordPolicyPlugin::class) || ! PasswordPolicyPlugin::get()->requiresPasswordChange(Guardian::user())) {
            return $next($request);
        }

        if ($request->expectsJson()) {
            abort(403, __('You must change your password before continuing.'));
        }

        // Kept as the intended URL, where the user goes after changing it.
        return Redirect::guest(PasswordPolicyPlugin::get()->getPasswordChangeFeature()->getUrl());
    }
}
