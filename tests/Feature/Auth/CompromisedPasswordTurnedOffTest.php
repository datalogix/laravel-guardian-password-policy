<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Validator;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())]);
});

beforeEach(function () {
    // How many times the verifier was asked, and what it answers.
    $this->asked = 0;
    $this->compromised = true;

    Notification::fake();
    $this->app->instance(UncompromisedVerifier::class, new class($this) implements UncompromisedVerifier
    {
        public function __construct(protected TestCase $test) {}

        public function verify($data)
        {
            $this->test->asked++;

            return ! $this->test->compromised;
        }
    });
});

test('a new password is not asked about without it', function () {
    expect(Validator::make(['password' => 'password123', 'password_confirmation' => 'password123'], ChangePassword::rules())->passes())->toBeTrue()
        ->and($this->asked)->toBe(0);
});

it('is off by default', function () {
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);

    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'password123']);

    expect($this->asked)->toBe(0)
        ->and($user->fresh()->password_change_required_at)->toBeNull();
});
