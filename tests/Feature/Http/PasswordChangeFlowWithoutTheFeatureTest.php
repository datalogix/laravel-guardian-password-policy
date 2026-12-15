<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Http;

use Datalogix\Guardian\Fortress;
use Illuminate\Support\Facades\Route;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()
            ->basic()
            ->authenticatedRoutes('dashboard', fn () => Route::get('dashboard', fn () => 'dashboard')),
    ]);
});

test('without the feature nothing changes', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);

    $this->actingAs($user)->get('/dashboard')->assertOk();
    $this->get('/change-password')->assertNotFound();
});
