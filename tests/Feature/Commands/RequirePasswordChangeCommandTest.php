<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Commands;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Exceptions\FortressIdException;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;

class RequirePasswordChangeCommandTest extends TestCase
{
    protected function fortresses(): array
    {
        return [
            Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make()),
            Fortress::make()->admin(),
        ];
    }

    public function test_it_marks_users_by_their_identifier(): void
    {
        $user = $this->createUser(['email' => 'jane@example.com']);
        $other = $this->createUser();

        $this->artisan('guardian:require-password-change', ['users' => ['JANE@example.com ']])
            ->expectsOutputToContain('1 user(s) must now change the password.')
            ->assertSuccessful();

        $this->assertTrue(PasswordPolicyPlugin::get()->requiresPasswordChange($user->fresh()));
        $this->assertFalse(PasswordPolicyPlugin::get()->requiresPasswordChange($other->fresh()));
    }

    public function test_it_marks_users_by_their_key(): void
    {
        $user = $this->createUser();

        $this->artisan('guardian:require-password-change', ['users' => [(string) $user->getKey()], '--id' => true])
            ->assertSuccessful();

        $this->assertNotNull($user->fresh()->password_change_required_at);
    }

    public function test_it_keeps_the_date_of_a_user_already_marked(): void
    {
        $requiredAt = now()->subWeek()->startOfSecond();
        $user = $this->createUser(['password_change_required_at' => $requiredAt]);

        $this->artisan('guardian:require-password-change', ['users' => [$user->email]])
            ->expectsOutputToContain('0 user(s) must now change the password.')
            ->assertSuccessful();

        $this->assertEquals($requiredAt, $user->fresh()->password_change_required_at);
    }

    public function test_it_reports_the_users_not_found(): void
    {
        $user = $this->createUser();

        $this->artisan('guardian:require-password-change', ['users' => [$user->email, 'missing@example.com']])
            ->expectsOutputToContain('Users not found: missing@example.com')
            ->assertFailed();

        $this->assertNotNull($user->fresh()->password_change_required_at);
    }

    public function test_it_marks_every_user_after_confirming(): void
    {
        $users = [$this->createUser(), $this->createUser()];

        $this->artisan('guardian:require-password-change', ['--all' => true])
            ->expectsConfirmation('Make every user of the [default] fortress change the password?', 'yes')
            ->expectsOutputToContain('2 user(s) must now change the password.')
            ->assertSuccessful();

        foreach ($users as $user) {
            $this->assertNotNull($user->fresh()->password_change_required_at);
        }
    }

    public function test_every_user_leaves_out_those_of_another_fortress(): void
    {
        $user = $this->createUser();
        $another = $this->createUser(['can_access' => false]);

        $this->artisan('guardian:require-password-change', ['--all' => true, '--force' => true])
            ->expectsOutputToContain('1 user(s) must now change the password.')
            ->assertSuccessful();

        $this->assertNotNull($user->fresh()->password_change_required_at);
        $this->assertNull($another->fresh()->password_change_required_at);
    }

    public function test_a_user_of_another_fortress_is_not_found(): void
    {
        $another = $this->createUser(['can_access' => false]);

        $this->artisan('guardian:require-password-change', ['users' => [$another->email]])
            ->expectsOutputToContain("Users not found: {$another->email}")
            ->assertFailed();
    }

    public function test_marking_every_user_can_be_cancelled(): void
    {
        $user = $this->createUser();

        $this->artisan('guardian:require-password-change', ['--all' => true])
            ->expectsConfirmation('Make every user of the [default] fortress change the password?', 'no')
            ->assertFailed();

        $this->assertNull($user->fresh()->password_change_required_at);
    }

    public function test_it_clears_the_requirement(): void
    {
        $users = [
            $this->createUser(['password_change_required_at' => now()]),
            $this->createUser(['password_change_required_at' => now()]),
        ];
        $this->createUser();

        $this->artisan('guardian:require-password-change', ['--all' => true, '--clear' => true, '--force' => true])
            ->expectsOutputToContain('Removed the password change requirement from 2 user(s).')
            ->assertSuccessful();

        foreach ($users as $user) {
            $this->assertNull($user->fresh()->password_change_required_at);
        }
    }

    public function test_clearing_every_user_asks_first(): void
    {
        $user = $this->createUser(['password_change_required_at' => now()]);

        $this->artisan('guardian:require-password-change', ['--all' => true, '--clear' => true])
            ->expectsConfirmation('Remove the requirement from every user of the [default] fortress?', 'no')
            ->assertFailed();

        $this->assertNotNull($user->fresh()->password_change_required_at);
    }

    public function test_it_marks_a_boolean_column_with_true(): void
    {
        Schema::table('users', fn ($table) => $table->boolean('must_change_password')->default(false));
        config(['guardian-password-policy.column' => 'must_change_password']);

        $user = $this->createUser()->fresh();

        $this->artisan('guardian:require-password-change', ['users' => [$user->email]])->assertSuccessful();

        $this->assertTrue((bool) $user->fresh()->must_change_password);
    }

    public function test_a_mistyped_fortress_marks_nobody(): void
    {
        $user = $this->createUser();

        try {
            $this->artisan('guardian:require-password-change', ['--all' => true, '--force' => true, '--fortress' => 'amdin'])->run();
            $this->fail('The default fortress was used instead.');
        } catch (FortressIdException) {
            // expected
        }

        $this->assertNull($user->fresh()->password_change_required_at);
    }

    public function test_it_needs_users_or_all(): void
    {
        $this->artisan('guardian:require-password-change')
            ->expectsOutputToContain('Pass the users to mark, or --all to mark every one of them.')
            ->assertFailed();
    }

    public function test_it_refuses_users_and_all_together(): void
    {
        $this->artisan('guardian:require-password-change', ['users' => ['jane@example.com'], '--all' => true])
            ->assertFailed();
    }

    public function test_it_refuses_a_fortress_without_the_feature(): void
    {
        $user = $this->createUser();

        $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--fortress' => 'admin'])
            ->expectsOutputToContain('The [admin] fortress does not store the password change on a column')
            ->assertFailed();

        $this->assertNull($user->fresh()->password_change_required_at);
    }

    public function test_it_can_also_sign_them_out_everywhere(): void
    {
        $user = $this->createUser(['remember_token' => 'old-token']);
        $other = $this->createUser(['remember_token' => 'other-token']);

        $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--sign-out' => true])
            ->expectsOutputToContain('1 user(s) must now change the password.')
            ->assertSuccessful();

        $this->assertNotNull($user->fresh()->password_change_required_at);
        $this->assertNotSame('old-token', $user->fresh()->remember_token);
        $this->assertSame('other-token', $other->fresh()->remember_token);
    }

    public function test_signing_out_tells_the_user_in_a_single_alert(): void
    {
        Event::fake([AccountEventRecorded::class]);
        $user = $this->createUser();

        $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--sign-out' => true])->assertSuccessful();

        $this->assertCount(1, Event::dispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->tellUser));
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
            && $event->tellUser
            && $event->event === AccountEvent::SignedOutEverywhere
            && $event->details['notes'] === ['You will choose a new password the next time you sign in.']);
    }

    public function test_signing_out_a_user_already_marked_keeps_the_date(): void
    {
        $requiredAt = now()->subWeek()->startOfSecond();
        $user = $this->createUser(['password_change_required_at' => $requiredAt, 'remember_token' => 'old-token']);

        $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--sign-out' => true])
            ->expectsOutputToContain('0 user(s) must now change the password.')
            ->assertSuccessful();

        $this->assertEquals($requiredAt, $user->fresh()->password_change_required_at);
        $this->assertNotSame('old-token', $user->fresh()->remember_token);
    }

    public function test_signing_out_every_user_leaves_out_those_of_another_fortress(): void
    {
        $user = $this->createUser(['remember_token' => 'old-token']);
        $another = $this->createUser(['can_access' => false, 'remember_token' => 'another-token']);

        $this->artisan('guardian:require-password-change', ['--all' => true, '--force' => true, '--sign-out' => true])
            ->expectsOutputToContain('1 user(s) must now change the password.')
            ->assertSuccessful();

        $this->assertNotSame('old-token', $user->fresh()->remember_token);
        $this->assertSame('another-token', $another->fresh()->remember_token);
        $this->assertNull($another->fresh()->password_change_required_at);
    }

    public function test_it_refuses_sign_out_and_clear_together(): void
    {
        $user = $this->createUser(['password_change_required_at' => now(), 'remember_token' => 'old-token']);

        $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--sign-out' => true, '--clear' => true])
            ->expectsOutputToContain('Pass either --clear or --sign-out, not both.')
            ->assertFailed();

        $this->assertNotNull($user->fresh()->password_change_required_at);
        $this->assertSame('old-token', $user->fresh()->remember_token);
    }

    #[WithFortresses('withoutColumn')]
    public function test_without_the_column_it_signs_nobody_out(): void
    {
        $user = $this->createUser(['remember_token' => 'old-token']);

        $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--sign-out' => true])
            ->assertFailed();

        $this->assertSame('old-token', $user->fresh()->remember_token);
    }

    protected function withoutColumn(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false))];
    }

    #[WithFortresses('withoutColumn')]
    public function test_it_refuses_a_fortress_without_the_column(): void
    {
        $this->artisan('guardian:require-password-change', ['--all' => true, '--force' => true])
            ->assertFailed();
    }
}
