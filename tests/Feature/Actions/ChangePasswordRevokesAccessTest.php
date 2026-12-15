<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Actions;

use Datalogix\Guardian\Events\RevokingAccess;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\Event;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())]);
});

test('plugins are told to end what they keep but this session', function () {
    Event::fake([RevokingAccess::class]);
    $user = $this->createUser(['password_change_required_at' => now()]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();

    app(ChangePassword::class)(['password' => 'new-password-123', 'password_confirmation' => 'new-password-123']);

    Event::assertDispatched(RevokingAccess::class, fn (RevokingAccess $event) => $event->user->is($user)
        && $event->fortress === Guardian::getCurrentOrDefaultFortress()
        && ! $event->everywhere);
});
