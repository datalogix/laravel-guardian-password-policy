<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Support;

use Datalogix\Guardian\Actions\Register;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Exceptions\ChangePasswordException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordChangeTracker;
use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\MigratesPasswordChangedAt;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\TracksPasswordChanges;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(MigratesPasswordChangedAt::class, TracksPasswordChanges::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->product()->default()->plugin(PasswordPolicyPlugin::make(history: 2, passwordExpireDays: 90)),
        Fortress::make()->basic()->id('other')->path('other'),
    ]);
});

beforeEach(function () {
    Notification::fake();
});

test('a user registering gets the time of its password', function () {
    app(Register::class)([
        'name' => 'Jane',
        'identifier' => 'jane@example.com',
        'password' => 'A-new-safe-password-1',
        'password_confirmation' => 'A-new-safe-password-1',
    ]);

    expect($this->changedAt(User::where('email', 'jane@example.com')->firstOrFail())->isToday())->toBeTrue();
});

test('a user created by the application gets it too', function () {
    expect($this->changedAt($this->createUser())->isToday())->toBeTrue();
});

test('a time set on purpose is kept', function () {
    $user = $this->createUser(['password_changed_at' => now()->subDays(91)]);

    expect($this->changedAt($user)->isSameDay(now()->subDays(91)))->toBeTrue();

    $user->forceFill(['password' => 'A-new-safe-password-1', 'password_changed_at' => now()->subDays(10)])->save();

    expect($this->changedAt($user)->isSameDay(now()->subDays(10)))->toBeTrue();
});

test('the application changing the password starts the days again', function () {
    $user = $this->createUser(['password_changed_at' => now()->subDays(91)]);

    $user->update(['password' => 'A-new-safe-password-1']);

    expect($this->changedAt($user)->isToday())->toBeTrue()
        ->and(PasswordPolicyPlugin::get()->passwordHasExpired($user->fresh()))->toBeFalse();
});

test('saving anything else keeps it', function () {
    $user = $this->createUser(['password_changed_at' => now()->subDays(91)]);

    $user->update(['name' => 'Another name']);

    expect($this->changedAt($user)->isSameDay(now()->subDays(91)))->toBeTrue();
});

test('the application changing the password keeps the previous one in the history', function () {
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('first-password')]);

    $user->update(['password' => 'second-password']);

    expect(app(PasswordHistory::class)->count($user))->toBe(1)
        ->and(app(PasswordHistory::class)->contains($user, 'first-password', 2))->toBeTrue();
});

test('the hook keeps the previous password only once', function () {
    $user = $this->createUser(['password' => Hash::make('current-password')]);
    PasswordPolicyPlugin::get()->requirePasswordChange($user, alert: false);
    Guardian::auth()->login($user);
    Guardian::markPasswordConfirmed();

    app(ChangePassword::class)(['password' => 'A-new-safe-password-1', 'password_confirmation' => 'A-new-safe-password-1']);

    expect(app(PasswordHistory::class)->count($user))->toBe(1);
});

test('a reset in a fortress without the plugin still counts', function () {
    $user = $this->createUser([
        'email' => 'jane@example.com',
        'password' => Hash::make('first-password'),
        'password_changed_at' => now()->subDays(91),
        'password_change_required_at' => now(),
    ]);

    Guardian::setCurrentFortress(Guardian::getFortress('other'));
    $this->resetPassword($user, 'A-new-safe-password-1');

    expect($this->changedAt($user)->isToday())->toBeTrue()
        ->and($user->fresh()->password_change_required_at)->toBeNull()
        ->and(app(PasswordHistory::class)->count($user))->toBe(1)
        ->and(app(PasswordHistory::class)->contains($user, 'first-password', 2))->toBeTrue();

    // Back in the fortress of the policy, the password chosen before the reset is refused.
    Guardian::setCurrentFortress(Guardian::getDefaultFortress());
    PasswordPolicyPlugin::get()->requirePasswordChange($user = $user->fresh(), alert: false);
    Guardian::auth()->login($user);
    Guardian::markPasswordConfirmed();

    expect(fn () => app(ChangePassword::class)(['password' => 'first-password', 'password_confirmation' => 'first-password']))
        ->toThrow(ChangePasswordException::class, 'You used this password recently. Choose another one.');
});

test('a reset in a fortress without the plugin refuses a password used recently', function () {
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('first-password')]);
    $user->update(['password' => 'second-password']);

    Guardian::setCurrentFortress(Guardian::getFortress('other'));

    expect(fn () => $this->resetPassword($user->fresh(), 'first-password'))
        ->toThrow('You used this password recently. Choose another one.');
});

test('saving another model tracks nothing', function () {
    $model = new class extends Model
    {
        protected $table = 'password_histories';
    };

    app(PasswordChangeTracker::class)->saving($model);

    expect($model->isDirty())->toBeFalse();
});
