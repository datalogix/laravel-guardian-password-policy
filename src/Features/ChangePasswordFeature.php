<?php

namespace Datalogix\GuardianPasswordPolicy\Features;

use Datalogix\Guardian\Features\Feature;
use Datalogix\GuardianPasswordPolicy\Http\Responses\ChangePasswordResponse;

class ChangePasswordFeature extends Feature
{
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
        return ChangePasswordResponse::class;
    }

    protected function defaultMaxAttempts(): int|false
    {
        return 5;
    }

    protected function page(): string
    {
        return 'change-password';
    }

    public function registerRoutes(): void
    {
        $this->registerPageRoute($this->getRouteSlug(), $this->fortress->getAuthenticatedMiddleware());
    }
}
