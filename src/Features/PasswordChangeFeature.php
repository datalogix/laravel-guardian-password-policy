<?php

namespace Datalogix\GuardianPasswordPolicy\Features;

use Datalogix\Guardian\Features\Feature;
use Datalogix\GuardianPasswordPolicy\Http\Responses\PasswordChangeResponse;

class PasswordChangeFeature extends Feature
{
    protected function defaultRouteAction()
    {
        return $this->resolveComponent('change-password');
    }

    protected function defaultRouteSlug(): string
    {
        return 'change-password';
    }

    protected function defaultRouteName(): string
    {
        return 'auth.password.change';
    }

    protected function defaultResponse(): string
    {
        return PasswordChangeResponse::class;
    }

    protected function defaultMaxAttempts(): int|false
    {
        return 5;
    }

    protected function pageName(): string
    {
        return 'change-password';
    }

    public function registerRoutes(): void
    {
        $this->registerPageRoute($this->getRouteSlug(), $this->fortress->getAuthMiddleware());
    }
}
