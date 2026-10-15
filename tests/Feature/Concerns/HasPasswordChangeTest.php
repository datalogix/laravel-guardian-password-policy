<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Concerns;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\Exceptions\PasswordChangeConfigurationException;
use Datalogix\GuardianPasswordPolicy\Http\Middleware\RedirectIfPasswordChangeRequired;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Auth\GenericUser;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Schema;

class HasPasswordChangeTest extends TestCase
{
    public function test_it_is_off_without_the_plugin(): void
    {
        $fortress = Fortress::make()->basic();

        $this->assertFalse($fortress->hasPlugin(PasswordPolicyPlugin::class));
        $this->assertFalse(PasswordPolicyPlugin::enabledFor($fortress));
        $this->assertArrayNotHasKey('password-change', $fortress->getSignedInRequirements());
    }

    public function test_it_is_disabled_without_its_page(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(routeAction: false));
        $user = $this->createUser(['password_change_required_at' => now()]);

        $this->assertFalse(PasswordPolicyPlugin::enabledFor($fortress));
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->getPasswordChangeFeature()->hasFeature());
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user));
        $this->assertNull(PasswordPolicyPlugin::for($fortress)->getPasswordChangeMiddleware());
        $this->assertNull(PasswordPolicyPlugin::for($fortress)->passwordChangeUrl());
    }

    public function test_it_uses_the_default_route_and_middleware_once_enabled(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->getPasswordChangeFeature()->hasFeature());
        $this->assertSame('/change-password', PasswordPolicyPlugin::for($fortress)->getPasswordChangeFeature()->getRouteSlug());
        $this->assertSame('auth.password.change', PasswordPolicyPlugin::for($fortress)->getPasswordChangeFeature()->getRouteName());
        $this->assertSame('change-password', PasswordPolicyPlugin::for($fortress)->getPasswordChangeFeature()->getPageName());
        $this->assertSame(RedirectIfPasswordChangeRequired::class, PasswordPolicyPlugin::for($fortress)->getPasswordChangeMiddleware());
    }

    public function test_a_filled_column_requires_the_change(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser(['password_change_required_at' => now()])));
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser()));
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange(null));
    }

    public function test_require_password_change_fills_the_column(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
        $user = $this->createUser();

        PasswordPolicyPlugin::for($fortress)->requirePasswordChange($user);

        $this->assertNotNull($user->fresh()->password_change_required_at);
        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user->fresh()));
    }

    public function test_the_column_can_be_renamed(): void
    {
        config(['guardian-password-policy.column' => 'email_verified_at']);

        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

        $this->assertSame('email_verified_at', PasswordPolicyPlugin::for($fortress)->getPasswordChangeColumn());
        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser(['email_verified_at' => now()])));
    }

    public function test_require_when_can_also_require_the_change(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(
            requireWhen: fn ($user, Fortress $fortress) => $user->name === 'Expired',
        ));

        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser(['name' => 'Expired'])));
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser()));
    }

    public function test_require_when_must_return_true(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => 1));

        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser()));
    }

    public function test_require_when_works_for_users_that_are_not_models(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => true));

        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange(new GenericUser(['id' => 1])));
    }

    public function test_a_model_without_the_column_does_not_throw_when_missing_attributes_are_prevented(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
        $user = $this->createUser();
        $user->setRawAttributes(['id' => $user->getKey()]);

        Model::preventAccessingMissingAttributes();

        try {
            $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user));
        } finally {
            Model::preventAccessingMissingAttributes(false);
        }
    }

    public function test_without_the_column_only_require_when_decides(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(
            requireWhen: fn ($user) => $user->name === 'Expired',
            column: false,
        ));
        $user = $this->createUser(['password_change_required_at' => now()]);

        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->usesPasswordChangeColumn());
        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->hasPasswordChangeRequirementPolicy());
        $this->assertNull(PasswordPolicyPlugin::for($fortress)->getPasswordChangeColumn());
        $this->assertNull(PasswordPolicyPlugin::for($fortress)->clearedPasswordChangeColumn($user));
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user));
        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($this->createUser(['name' => 'Expired'])));
    }

    public function test_without_the_column_require_password_change_cannot_store_it(): void
    {
        $fortress = Fortress::make()->basic()->id('default')->plugin(PasswordPolicyPlugin::make(requireWhen: fn () => false, column: false));

        $this->expectException(PasswordChangeConfigurationException::class);
        $this->expectExceptionMessage(PasswordChangeConfigurationException::columnDisabled('default')->getMessage());

        PasswordPolicyPlugin::for($fortress)->requirePasswordChange($this->createUser());
    }

    public function test_requiring_a_change_without_the_feature_fails(): void
    {
        $this->expectException(PasswordChangeConfigurationException::class);
        $this->expectExceptionMessage(PasswordChangeConfigurationException::disabled('default')->getMessage());

        $fortress = Fortress::make()->basic()->id('default')->plugin(PasswordPolicyPlugin::make(routeAction: false));

        PasswordPolicyPlugin::for($fortress)->requirePasswordChange($this->createUser());
    }

    public function test_the_column_is_only_used_with_the_feature(): void
    {
        $this->assertFalse(PasswordPolicyPlugin::for(Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(routeAction: false)))->usesPasswordChangeColumn());
        $this->assertTrue(PasswordPolicyPlugin::for(Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make()))->usesPasswordChangeColumn());
    }

    public function test_a_timestamp_column_is_cleared_with_null(): void
    {
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());
        $user = $this->createUser(['password_change_required_at' => now()]);

        $this->assertSame(['password_change_required_at' => null], PasswordPolicyPlugin::for($fortress)->clearedPasswordChangeColumn($user));
    }

    protected function useBooleanColumn(): void
    {
        Schema::table('users', fn ($table) => $table->boolean('must_change_password')->default(false));
        config(['guardian-password-policy.column' => 'must_change_password']);
    }

    public function test_a_boolean_column_without_a_cast_works(): void
    {
        $this->useBooleanColumn();
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

        $user = $this->createUser()->fresh();
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user));

        PasswordPolicyPlugin::for($fortress)->requirePasswordChange($user);

        $user = $user->fresh();
        $this->assertTrue((bool) $user->must_change_password);
        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user));
        $this->assertSame(['must_change_password' => false], PasswordPolicyPlugin::for($fortress)->clearedPasswordChangeColumn($user));
    }

    public function test_a_boolean_column_with_a_cast_works(): void
    {
        $this->useBooleanColumn();
        $fortress = Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make());

        $user = $this->createUser();
        $user->mergeCasts(['must_change_password' => 'boolean']);
        $user->setRawAttributes([...$user->getAttributes(), 'must_change_password' => null]);

        PasswordPolicyPlugin::for($fortress)->requirePasswordChange($user);

        $this->assertTrue($user->must_change_password);
        $this->assertTrue(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user));
        $this->assertSame(['must_change_password' => false], PasswordPolicyPlugin::for($fortress)->clearedPasswordChangeColumn($user));

        $user->forceFill(['must_change_password' => false]);
        $this->assertFalse(PasswordPolicyPlugin::for($fortress)->requiresPasswordChange($user));
    }
}
