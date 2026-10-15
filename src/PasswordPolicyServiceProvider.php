<?php

namespace Datalogix\GuardianPasswordPolicy;

use Datalogix\Guardian\Events\ForgettingUserData;
use Datalogix\Guardian\Framework\Inertia\InertiaAdapter;
use Datalogix\Guardian\Framework\Livewire\LivewireAdapter;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\EventTypes;
use Datalogix\GuardianPasswordPolicy\Commands\RequirePasswordChangeCommand;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\Http\Middleware\RedirectIfPasswordChangeRequired;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPluginKit\Events\CollectingUserData;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use Livewire\Livewire;

class PasswordPolicyServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/guardian-password-policy.php', 'guardian-password-policy');

        $this->app->scoped(PasswordHistory::class);

        $this->callAfterResolving(EventTypes::class, fn (EventTypes $types) => $types->addAccountEvents(PasswordPolicyAccountEvent::class));
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/guardian-password-policy.php' => config_path('guardian-password-policy.php'),
        ], 'guardian-password-policy-config');

        // The tags of Guardian: publishing its migrations, views or pages publishes those of the plugin too.
        $this->publishesMigrations([
            __DIR__.'/../database/migrations' => database_path('migrations'),
        ], 'guardian-migrations');

        $this->loadViewsFrom(__DIR__.'/../resources/views', 'guardian');
        $this->publishes([
            __DIR__.'/../resources/views' => $this->app->resourcePath('views/vendor/guardian'),
        ], 'guardian-views');

        $pages = $this->app->resourcePath('js/pages/'.InertiaAdapter::DEFAULT_PREFIX);
        $this->publishes([__DIR__.'/../resources/js/vue' => $pages], 'guardian-inertia-vue');
        $this->publishes([__DIR__.'/../resources/js/react' => $pages], 'guardian-inertia-react');

        // Like Guardian's: its own folder, as the files of both would have the same names.
        $this->loadJsonTranslationsFrom(__DIR__.'/../resources/lang');
        $this->loadJsonTranslationsFrom($this->app->langPath('vendor/guardian-password-policy'));
        $this->publishes([
            __DIR__.'/../resources/lang' => $this->app->langPath('vendor/guardian-password-policy'),
        ], 'guardian-password-policy-lang');
        Guardian::registerPageLines(__DIR__.'/../resources/lines.json');

        // Rolling back finds them even once no fortress uses the plugin; the fortresses that do load them otherwise.
        if ((config('guardian.migrations') ?? true) && $this->app->runningConsoleCommand('migrate:rollback', 'migrate:reset', 'migrate:status')) {
            $this->loadMigrationsFrom([
                __DIR__.'/../database/migrations/2026_01_01_000003_add_password_change_column_to_users_table.php',
                __DIR__.'/../database/migrations/2026_01_01_000004_create_password_histories_table.php',
            ]);
        }

        if ($this->app->make(LivewireAdapter::class)->isInstalled()) {
            // So a page opened before the change was required cannot keep acting.
            Livewire::addPersistentMiddleware([RedirectIfPasswordChangeRequired::class]);
        }

        Event::listen(CollectingUserData::class, fn (CollectingUserData $event) => $event->add(
            'previous_passwords',
            app(PasswordHistory::class)->count($event->user),
        ));
        // Its old password hashes go at once, even for a soft deleted user who may come back.
        Event::listen(ForgettingUserData::class, fn (ForgettingUserData $event) => app(PasswordHistory::class)->forget($event->user));

        if ($this->app->runningInConsole()) {
            $this->commands([RequirePasswordChangeCommand::class]);
        }
    }
}
