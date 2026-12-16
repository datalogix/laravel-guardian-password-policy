<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\Actions\ChangePassword;
use Datalogix\GuardianPasswordPolicy\Enums\PasswordPolicyAccountEvent;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Support\Auth\CompromisedPasswords;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Validator;
use RuntimeException;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhenCompromised: true))]);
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

test('logging in with a breached password requires a new one', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);

    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'password123']);

    expect($user->fresh()->password_change_required_at)->not->toBeNull();
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
        && $event->type === PasswordPolicyAccountEvent::PasswordChangeRequired
        && $event->details === ['reason' => 'compromised']
        && ! $event->notifyUser);
    Event::assertNotDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->notifyUser && $event->type->isSecurityEvent());
});

test('the page tells why until the password changes', function () {
    $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);
    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'password123']);

    $this->get('/change-password')->assertSee('change-password compromised');

    $this->compromised = false;
    app(ChangePassword::class)(['password' => 'A-new-safe-password-1', 'password_confirmation' => 'A-new-safe-password-1']);

    expect(PasswordPolicyPlugin::get()->getPasswordChangeReason())->toBeNull();
})->group('livewire');

test('logging in again tells why although it was already required', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);
    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'password123']);
    Guardian::auth()->logout();
    session()->flush();

    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'password123']);

    expect(PasswordPolicyPlugin::get()->getPasswordChangeReason())->toBe('compromised')
        ->and(Event::dispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user) && $event->type === PasswordPolicyAccountEvent::PasswordChangeRequired))->toHaveCount(1);
});

test('the reason belongs to the user it was found for', function () {
    $jane = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);
    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'password123']);

    $this->compromised = false;
    $john = $this->createUser(['email' => 'john@example.com', 'password' => Hash::make('a-safe-password'), 'password_change_required_at' => now()]);
    app(Login::class)(['identifier' => 'john@example.com', 'password' => 'a-safe-password']);

    expect(PasswordPolicyPlugin::get()->getPasswordChangeReason())->toBeNull()
        ->and(PasswordPolicyPlugin::get()->getPasswordChangeReason($john))->toBeNull()
        ->and(PasswordPolicyPlugin::get()->getPasswordChangeReason($jane))->toBe('compromised');
});

test('a safe password is asked about once', function () {
    $this->compromised = false;
    $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('a-safe-password')]);

    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'a-safe-password']);
    app(Login::class)(['identifier' => 'jane@example.com', 'password' => 'a-safe-password']);

    expect($this->asked)->toBe(1)
        ->and($user->fresh()->password_change_required_at)->toBeNull();
});

test('a new password from a breach is refused', function () {
    $validator = Validator::make(['password' => 'password123', 'password_confirmation' => 'password123'], ChangePassword::rules());

    expect(array_keys($validator->errors()->toArray()))->toBe(['password'])
        ->and($this->asked)->toBe(1);
});

test('laravels verifier is asked and a failure is safe', function () {
    $this->app->forgetInstance(UncompromisedVerifier::class);
    $hash = strtoupper(sha1('password123'));
    Http::fake([
        'api.pwnedpasswords.com/range/'.substr($hash, 0, 5) => Http::response(substr($hash, 5).':42'),
        '*' => Http::response('', 500),
    ]);

    expect(app(CompromisedPasswords::class)->isCompromised($this->createUser(), 'password123'))->toBeTrue()
        ->and(app(CompromisedPasswords::class)->isCompromised($this->createUser(), 'another-password'))->toBeFalse();
});

test('a failing verifier of the application is safe and reported', function () {
    $this->app->instance(UncompromisedVerifier::class, new class implements UncompromisedVerifier
    {
        public function verify($data): void
        {
            throw new RuntimeException('The verifier is down.');
        }
    });
    $reported = [];
    $this->app->make(ExceptionHandler::class)->reportable(function (RuntimeException $exception) use (&$reported) {
        $reported[] = $exception->getMessage();
    });

    expect(app(CompromisedPasswords::class)->isCompromised($this->createUser(), 'password123'))->toBeFalse()
        ->and($reported)->toBe(['The verifier is down.']);
});

test('a failure is not kept as safe', function () {
    $this->app->forgetInstance(UncompromisedVerifier::class);
    Http::fake(['*' => Http::response('', 500)]);
    $user = $this->createUser();

    expect(app(CompromisedPasswords::class)->isCompromised($user, 'password123'))->toBeFalse()
        ->and(app(CompromisedPasswords::class)->isCompromised($user, 'password123'))->toBeFalse();

    Http::assertSentCount(2);
});

test('a safe answer from have i been pwned is kept', function () {
    $this->app->forgetInstance(UncompromisedVerifier::class);
    Http::fake(['*' => Http::response('0000000000000000000000000000000000A:0')]);
    $user = $this->createUser();

    expect(app(CompromisedPasswords::class)->isCompromised($user, 'password123'))->toBeFalse()
        ->and(app(CompromisedPasswords::class)->isCompromised($user, 'password123'))->toBeFalse();

    Http::assertSentCount(1);
});

test('have i been pwned out of reach is safe and reported', function () {
    $this->app->forgetInstance(UncompromisedVerifier::class);
    Http::fake(fn () => throw new ConnectionException('Have I Been Pwned is out of reach.'));
    $reported = [];
    $this->app->make(ExceptionHandler::class)->reportable(function (ConnectionException $exception) use (&$reported) {
        $reported[] = $exception->getMessage();
    });

    expect(app(CompromisedPasswords::class)->isCompromised($this->createUser(), 'password123'))->toBeFalse()
        ->and($reported)->toBe(['Have I Been Pwned is out of reach.']);
});

test('a new password that could not be checked is accepted by default', function () {
    $this->app->forgetInstance(UncompromisedVerifier::class);
    Http::fake(['*' => Http::response('', 500)]);

    expect(Validator::make(['password' => 'A-new-safe-password-1', 'password_confirmation' => 'A-new-safe-password-1'], ChangePassword::rules())->passes())->toBeTrue();
});
