<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Tallkit;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPluginKit\Testing\Fixtures\User;
use Illuminate\Support\Facades\Notification;
use PHPUnit\Framework\Attributes\Group;

#[Group('tallkit')]
class AccountPagesTest extends TallkitTestCase
{
    protected function fortresses(): array
    {
        return [
            Fortress::make()->product()->default()
                ->emailVerification(isRequired: false)
                ->plugin(PasswordPolicyPlugin::make())
                ->passwordUpdate(),
        ];
    }

    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
    }

    protected function signIn(array $attributes = []): User
    {
        $user = $this->createUser(['email' => 'me@example.com', 'email_verified_at' => now(), ...$attributes]);
        $this->actingAs($user);

        return $user;
    }

    public function test_forced_password_change(): void
    {
        $this->signIn(['password_change_required_at' => now()]);

        $this->assertRendersInBothLanguages(fn () => $this->get('/change-password'), [
            'Change your password',
            'You need to choose a new password before continuing.',
            'Log out',
        ]);
    }

    public function test_forced_password_change_after_a_breach(): void
    {
        $this->signIn(['password_change_required_at' => now()]);
        PasswordPolicyPlugin::get()->rememberPasswordChangeReason('compromised');

        $this->assertRendersInBothLanguages(fn () => $this->get('/change-password'), [
            'Your password appeared in a data breach of another website. Choose a new one to continue.',
        ]);
    }
}
