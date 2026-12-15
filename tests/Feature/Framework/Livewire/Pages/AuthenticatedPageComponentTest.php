<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\Plugins\DashboardPlugin;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(DashboardPlugin::make())->plugin(PasswordPolicyPlugin::make())]);
});

test('a password change the fortress asked for comes first', function () {
    $this->actingAs($this->createUser(['password_change_required_at' => now()]))
        ->get('/dashboard')
        ->assertRedirect(url('/change-password'));
});
