<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Rules\NotCompromised;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Validator;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhenCompromised: true, compromisedFailClosed: true))]);
});

beforeEach(function () {
    Notification::fake();
    // Laravel's verifier: Have I Been Pwned, faked below.
    $this->app->forgetInstance(UncompromisedVerifier::class);
});

test('a new password that could not be checked is refused', function () {
    Http::fake(['*' => Http::response('', 500)]);

    $validator = Validator::make(['password' => 'A-new-safe-password-1', 'password_confirmation' => 'A-new-safe-password-1'], ChangePassword::rules());

    expect($validator->errors()->get('password'))->toBe(['The password could not be checked against data leaks. Please try again later.']);
});

test('a new password found safe is accepted', function () {
    Http::fake(['*' => Http::response('0000000000000000000000000000000000A:0')]);

    expect(Validator::make(['password' => 'A-new-safe-password-1', 'password_confirmation' => 'A-new-safe-password-1'], ChangePassword::rules())->passes())->toBeTrue();
});

test('a new password from a breach is still refused as breached', function () {
    $hash = strtoupper(sha1('password123'));
    Http::fake(['*' => Http::response(substr($hash, 5).':42')]);

    $validator = Validator::make(['password' => 'password123', 'password_confirmation' => 'password123'], ChangePassword::rules());

    expect($validator->errors()->get('password'))->toBe(['The given password has appeared in a data leak. Please choose a different password.']);
});

test('logging in while the service is down still lets the user in', function () {
    // The password typed was right: refusing it would lock every user out while the service is down.
    Http::fake(['*' => Http::response('', 500)]);
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);

    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'password123']);

    expect(Guardian::auth()->user()?->is($user))->toBeTrue()
        ->and(PasswordPolicyPlugin::get()->requiresPasswordChange($user->fresh()))->toBeFalse();
});

test('the rule of the application refuses it only when asked to', function () {
    Http::fake(['*' => Http::response('', 500)]);

    expect(Validator::make(['password' => 'password123'], ['password' => [new NotCompromised]])->passes())->toBeTrue()
        ->and(Validator::make(['password' => 'password123'], ['password' => [new NotCompromised(failClosed: true)]])->passes())->toBeFalse()
        ->and(Validator::make(['password' => ['password123']], ['password' => [new NotCompromised(failClosed: true)]])->passes())->toBeTrue();
});
