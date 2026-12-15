<?php

namespace Datalogix\GuardianPasswordPolicy;

use Datalogix\Guardian\Events\CollectingUserData;
use Datalogix\Guardian\Events\ForgettingUserData;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Plugins\RegistersPluginFiles;
use Datalogix\GuardianPasswordPolicy\Commands\RequirePasswordChangeCommand;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordChangeTracker;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;

class PasswordPolicyServiceProvider extends ServiceProvider
{
    use RegistersPluginFiles;

    public function register(): void
    {
        $this->registerPluginFiles('guardian-password-policy', dirname(__DIR__));

        $this->app->scoped(PasswordHistory::class);
        $this->app->scoped(PasswordChangeTracker::class);

        Guardian::registerAccountEvents(PasswordPolicyAccountEvent::class);
    }

    public function boot(): void
    {
        Event::listen(CollectingUserData::class, fn (CollectingUserData $event) => $event->addSection('password-policy', [
            'previous_passwords' => app(PasswordHistory::class)->count($event->user),
        ]));
        // Its old password hashes go at once, even for a soft deleted user who may come back.
        Event::listen(ForgettingUserData::class, fn (ForgettingUserData $event) => app(PasswordHistory::class)->forget($event->user));

        // Every model: the fortresses of a model are only known once registered, possibly after booting.
        Event::listen('eloquent.saving: *', function (string $event, array $payload): void {
            app(PasswordChangeTracker::class)->saving($payload[0]);
        });

        if ($this->app->runningInConsole()) {
            $this->commands([RequirePasswordChangeCommand::class]);
        }
    }
}
