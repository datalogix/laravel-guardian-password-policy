<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Auth\GenericUser;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Schema;

function useBooleanColumn(): void
{
    Schema::table('users', fn ($table) => $table->boolean('must_change_password')->default(false));
    config(['guardian-password-policy.columns.password_change_required_at' => 'must_change_password']);
}

it('is disabled without its page', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(changePassword: false));
    $user = $this->createUser(['password_change_required_at' => now()]);

    expect(PasswordPolicyPlugin::enabledFor($fortress))->toBeFalse()
        ->and(PasswordPolicyPlugin::for($fortress)->getChangePasswordFeature()->isEnabled())->toBeFalse()
        ->and(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user))->toBeFalse()
        ->and($fortress->findUnmetAuthenticatedRequirement($user))->toBeNull()
        ->and(PasswordPolicyPlugin::for($fortress)->getChangePasswordUrl())->toBeNull();
});

it('uses the default route and requirement once enabled', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
    $feature = PasswordPolicyPlugin::for($fortress)->getChangePasswordFeature();

    expect($feature->isEnabled())->toBeTrue()
        ->and($feature->getRouteSlug())->toBe('/change-password')
        ->and($feature->getRouteName())->toBe('auth.password.change')
        ->and($feature->getPage())->toBe('change-password')
        ->and($fortress->getAuthenticatedRequirements())->toHaveKey('password-change');
});

test('a filled column requires the change', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

    expect(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser(['password_change_required_at' => now()])))->toBeTrue()
        ->and(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser()))->toBeFalse()
        ->and(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange(null))->toBeFalse();
});

test('require password change fills the column', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
    $user = $this->createUser();

    PasswordPolicyPlugin::for($fortress)->requirePasswordChange($user);

    expect($user->fresh()->password_change_required_at)->not->toBeNull()
        ->and(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user->fresh()))->toBeTrue();
});

test('require when can also require the change', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(
        requireWhen: fn ($user, Fortress $fortress) => $user->name === 'Expired',
    ));

    expect(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser(['name' => 'Expired'])))->toBeTrue()
        ->and(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser()))->toBeFalse();
});

test('require when must return true', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => 1));

    expect(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser()))->toBeFalse();
});

test('require when works for users that are not models', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => true));

    expect(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange(new GenericUser(['id' => 1])))->toBeTrue();
});

test('a model without the column does not throw when missing attributes are prevented', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
    $user = $this->createUser();
    $user->setRawAttributes(['id' => $user->getKey()]);

    Model::preventAccessingMissingAttributes();

    try {
        expect(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user))->toBeFalse();
    } finally {
        Model::preventAccessingMissingAttributes(false);
    }
});

test('without the column only require when decides', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(
        requireWhen: fn ($user) => $user->name === 'Expired',
        column: false,
    ));
    $user = $this->createUser(['password_change_required_at' => now()]);
    $plugin = PasswordPolicyPlugin::for($fortress);

    expect($plugin->usesPasswordChangeColumn())->toBeFalse()
        ->and($plugin->hasPasswordChangeRequirementPolicy())->toBeTrue()
        ->and($plugin->getPasswordChangeColumn())->toBeNull()
        ->and($plugin->clearedPasswordChangeColumn($user))->toBeNull()
        ->and($plugin->requiresPasswordChange($user))->toBeFalse()
        ->and($plugin->requiresPasswordChange($this->createUser(['name' => 'Expired'])))->toBeTrue();
});

test('without the column require password change cannot store it', function () {
    $fortress = Fortress::make()->basic()->id('default')->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false));

    expect(fn () => PasswordPolicyPlugin::for($fortress)->requirePasswordChange($this->createUser()))
        ->toThrow(PasswordChangeConfigurationException::class, PasswordChangeConfigurationException::columnDisabled('default')->getMessage());
});

test('requiring a change without the feature fails', function () {
    $fortress = Fortress::make()->basic()->id('default')->plugin(PasswordPolicyPlugin::make(changePassword: false));

    expect(fn () => PasswordPolicyPlugin::for($fortress)->requirePasswordChange($this->createUser()))
        ->toThrow(PasswordChangeConfigurationException::class, PasswordChangeConfigurationException::disabled('default')->getMessage());
});

test('the column is only used with the feature', function () {
    expect(PasswordPolicyPlugin::for(Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(changePassword: false)))->usesPasswordChangeColumn())->toBeFalse()
        ->and(PasswordPolicyPlugin::for(Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make()))->usesPasswordChangeColumn())->toBeTrue();
});

test('a timestamp column is cleared with null', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
    $user = $this->createUser(['password_change_required_at' => now()]);

    expect(PasswordPolicyPlugin::for($fortress)->clearedPasswordChangeColumn($user))->toBe(['password_change_required_at' => null]);
});

test('a boolean column without a cast works', function () {
    useBooleanColumn();
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

    $user = $this->createUser()->fresh();
    expect(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user))->toBeFalse();

    PasswordPolicyPlugin::for($fortress)->requirePasswordChange($user);

    $user = $user->fresh();
    expect((bool) $user->must_change_password)->toBeTrue()
        ->and(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user))->toBeTrue()
        ->and(PasswordPolicyPlugin::for($fortress)->clearedPasswordChangeColumn($user))->toBe(['must_change_password' => false]);
});

test('a boolean column with a cast works', function () {
    useBooleanColumn();
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

    $user = $this->createUser();
    $user->mergeCasts(['must_change_password' => 'boolean']);
    $user->setRawAttributes([...$user->getAttributes(), 'must_change_password' => null]);

    PasswordPolicyPlugin::for($fortress)->requirePasswordChange($user);

    expect($user->must_change_password)->toBeTrue()
        ->and(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user))->toBeTrue()
        ->and(PasswordPolicyPlugin::for($fortress)->clearedPasswordChangeColumn($user))->toBe(['must_change_password' => false]);

    $user->forceFill(['must_change_password' => false]);
    expect(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user))->toBeFalse();
});

it('knows its fortress', function () {
    $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

    expect(PasswordPolicyPlugin::for($fortress)->getFortress())->toBe($fortress);
});
