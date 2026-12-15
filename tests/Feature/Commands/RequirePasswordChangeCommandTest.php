<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Commands;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Exceptions\FortressRegistryConfigurationException;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make()),
        Fortress::make()->admin(),
    ]);
});

it('marks users by their identifier', function () {
    $user = $this->createUser(['email' => 'jane@example.com']);
    $other = $this->createUser();

    $this->artisan('guardian:require-password-change', ['users' => ['JANE@example.com ']])
        ->expectsOutputToContain('1 user(s) must now change the password.')
        ->assertSuccessful();

    expect(PasswordPolicyPlugin::get()->requiresPasswordChange($user->fresh()))->toBeTrue()
        ->and(PasswordPolicyPlugin::get()->requiresPasswordChange($other->fresh()))->toBeFalse();
});

it('marks users by their key', function () {
    $user = $this->createUser();

    $this->artisan('guardian:require-password-change', ['users' => [(string) $user->getKey()], '--id' => true])
        ->assertSuccessful();

    expect($user->fresh()->password_change_required_at)->not->toBeNull();
});

it('keeps the date of a user already marked', function () {
    $requiredAt = now()->subWeek()->startOfSecond();
    $user = $this->createUser(['password_change_required_at' => $requiredAt]);

    $this->artisan('guardian:require-password-change', ['users' => [$user->email]])
        ->expectsOutputToContain('0 user(s) must now change the password.')
        ->assertSuccessful();

    expect($user->fresh()->password_change_required_at)->toEqual($requiredAt);
});

it('reports the users not found', function () {
    $user = $this->createUser();

    $this->artisan('guardian:require-password-change', ['users' => [$user->email, 'missing@example.com']])
        ->expectsOutputToContain('Users not found: missing@example.com')
        ->assertFailed();

    expect($user->fresh()->password_change_required_at)->not->toBeNull();
});

it('marks every user after confirming', function () {
    $users = [$this->createUser(), $this->createUser()];

    $this->artisan('guardian:require-password-change', ['--all' => true])
        ->expectsConfirmation('Make every user of the [default] fortress change the password?', 'yes')
        ->expectsOutputToContain('2 user(s) must now change the password.')
        ->assertSuccessful();

    foreach ($users as $user) {
        expect($user->fresh()->password_change_required_at)->not->toBeNull();
    }
});

test('every user leaves out those of another fortress', function () {
    $user = $this->createUser();
    $another = $this->createUser(['can_access' => false]);

    $this->artisan('guardian:require-password-change', ['--all' => true, '--force' => true])
        ->expectsOutputToContain('1 user(s) must now change the password.')
        ->assertSuccessful();

    expect($user->fresh()->password_change_required_at)->not->toBeNull()
        ->and($another->fresh()->password_change_required_at)->toBeNull();
});

test('a user of another fortress is not found', function () {
    $another = $this->createUser(['can_access' => false]);

    $this->artisan('guardian:require-password-change', ['users' => [$another->email]])
        ->expectsOutputToContain("Users not found: {$another->email}")
        ->assertFailed();
});

test('marking every user can be cancelled', function () {
    $user = $this->createUser();

    $this->artisan('guardian:require-password-change', ['--all' => true])
        ->expectsConfirmation('Make every user of the [default] fortress change the password?', 'no')
        ->assertFailed();

    expect($user->fresh()->password_change_required_at)->toBeNull();
});

it('clears the requirement', function () {
    $users = [
        $this->createUser(['password_change_required_at' => now()]),
        $this->createUser(['password_change_required_at' => now()]),
    ];
    $this->createUser();

    $this->artisan('guardian:require-password-change', ['--all' => true, '--clear' => true, '--force' => true])
        ->expectsOutputToContain('Removed the password change requirement from 2 user(s).')
        ->assertSuccessful();

    foreach ($users as $user) {
        expect($user->fresh()->password_change_required_at)->toBeNull();
    }
});

test('clearing every user asks first', function () {
    $user = $this->createUser(['password_change_required_at' => now()]);

    $this->artisan('guardian:require-password-change', ['--all' => true, '--clear' => true])
        ->expectsConfirmation('Remove the requirement from every user of the [default] fortress?', 'no')
        ->assertFailed();

    expect($user->fresh()->password_change_required_at)->not->toBeNull();
});

it('marks a boolean column with true', function () {
    Schema::table('users', fn ($table) => $table->boolean('must_change_password')->default(false));
    config(['guardian-password-policy.columns.password_change_required_at' => 'must_change_password']);

    $user = $this->createUser()->fresh();

    $this->artisan('guardian:require-password-change', ['users' => [$user->email]])->assertSuccessful();

    expect((bool) $user->fresh()->must_change_password)->toBeTrue();
});

test('a mistyped fortress marks nobody', function () {
    $user = $this->createUser();

    expect(fn () => $this->artisan('guardian:require-password-change', ['--all' => true, '--force' => true, '--fortress' => 'amdin'])->run())
        ->toThrow(FortressRegistryConfigurationException::class)
        ->and($user->fresh()->password_change_required_at)->toBeNull();
});

it('needs users or all', function () {
    $this->artisan('guardian:require-password-change')
        ->expectsOutputToContain('Pass the users to mark, or --all to mark every one of them.')
        ->assertFailed();
});

it('refuses users and all together', function () {
    $this->artisan('guardian:require-password-change', ['users' => ['jane@example.com'], '--all' => true])
        ->assertFailed();
});

it('refuses a fortress without the feature', function () {
    $user = $this->createUser();

    $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--fortress' => 'admin'])
        ->expectsOutputToContain('The [admin] fortress does not store the password change on a column')
        ->assertFailed();

    expect($user->fresh()->password_change_required_at)->toBeNull();
});

it('can also log them out everywhere', function () {
    $user = $this->createUser(['remember_token' => 'old-token']);
    $other = $this->createUser(['remember_token' => 'other-token']);

    $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--logout' => true])
        ->expectsOutputToContain('Logged out 1 user(s) everywhere and marked 1 to change the password')
        ->assertSuccessful();

    expect($user->fresh()->password_change_required_at)->not->toBeNull()
        ->and($user->fresh()->remember_token)->not->toBe('old-token')
        ->and($other->fresh()->remember_token)->toBe('other-token');
});

test('logging out tells the user in a single alert', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = $this->createUser();

    $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--logout' => true])->assertSuccessful();

    expect(Event::dispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->notifyUser))->toHaveCount(1);
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
        && $event->notifyUser
        && $event->type === AccountEvent::LoggedOutEverywhere
        && $event->details['notes'] === ['You will choose a new password the next time you log in.']);
});

test('logging out a user already marked keeps the date', function () {
    $requiredAt = now()->subWeek()->startOfSecond();
    $user = $this->createUser(['password_change_required_at' => $requiredAt, 'remember_token' => 'old-token']);

    $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--logout' => true])
        ->expectsOutputToContain('Logged out 1 user(s) everywhere and marked 0 to change the password')
        ->assertSuccessful();

    expect($user->fresh()->password_change_required_at)->toEqual($requiredAt)
        ->and($user->fresh()->remember_token)->not->toBe('old-token');
});

test('logging out every user leaves out those of another fortress', function () {
    $user = $this->createUser(['remember_token' => 'old-token']);
    $another = $this->createUser(['can_access' => false, 'remember_token' => 'another-token']);

    $this->artisan('guardian:require-password-change', ['--all' => true, '--force' => true, '--logout' => true])
        ->expectsOutputToContain('Logged out 1 user(s) everywhere and marked 1 to change the password')
        ->assertSuccessful();

    expect($user->fresh()->remember_token)->not->toBe('old-token')
        ->and($another->fresh()->remember_token)->toBe('another-token')
        ->and($another->fresh()->password_change_required_at)->toBeNull();
});

it('refuses logout and clear together', function () {
    $user = $this->createUser(['password_change_required_at' => now(), 'remember_token' => 'old-token']);

    $this->artisan('guardian:require-password-change', ['users' => [$user->email], '--logout' => true, '--clear' => true])
        ->expectsOutputToContain('Pass either --clear or --logout, not both.')
        ->assertFailed();

    expect($user->fresh()->password_change_required_at)->not->toBeNull()
        ->and($user->fresh()->remember_token)->toBe('old-token');
});
