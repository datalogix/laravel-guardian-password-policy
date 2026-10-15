<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use PHPUnit\Framework\Attributes\Group;

#[Group('livewire')]
class UpdatePasswordComponentTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->passwordUpdate()->plugin(PasswordPolicyPlugin::make())];
    }

    public function test_a_password_change_the_fortress_asked_for_comes_first(): void
    {
        $this->actingAs($this->createUser(['password_change_required_at' => now()]))
            ->get('/account/password')
            ->assertRedirect(url('/change-password'));
    }
}
