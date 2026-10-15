<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Actions;

use Datalogix\Guardian\Events\RevokingAccess;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Support\Facades\Event;

class ChangePasswordRevokesAccessTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())];
    }

    public function test_plugins_are_told_to_end_what_they_keep_but_this_session(): void
    {
        Event::fake([RevokingAccess::class]);
        $user = $this->createUser(['password_change_required_at' => now()]);
        $this->actingAs($user);

        app(ChangePassword::class)(['password' => 'new-password-123', 'password_confirmation' => 'new-password-123']);

        Event::assertDispatched(RevokingAccess::class, fn (RevokingAccess $event) => $event->user->is($user)
            && $event->fortress === Guardian::getCurrentOrDefaultFortress()
            && ! $event->everywhere);
    }
}
