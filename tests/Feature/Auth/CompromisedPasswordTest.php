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
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Validator;

class CompromisedPasswordTest extends TestCase
{
    public int $asked = 0;

    public bool $compromised = true;

    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make(requireWhenCompromised: true))];
    }

    protected function withoutIt(): array
    {
        return [Fortress::make()->basic()->plugin(PasswordPolicyPlugin::make())];
    }

    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
        $test = $this;
        $this->app->instance(UncompromisedVerifier::class, new class($test) implements UncompromisedVerifier
        {
            public function __construct(protected CompromisedPasswordTest $test) {}

            public function verify($data)
            {
                $this->test->asked++;

                return ! $this->test->compromised;
            }
        });
    }

    public function test_signing_in_with_a_breached_password_requires_a_new_one(): void
    {
        Event::fake([AccountEventRecorded::class]);
        $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);

        app(Login::class)(['login' => 'jane@example.com', 'password' => 'password123']);

        $this->assertNotNull($user->fresh()->password_change_required_at);
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
            && $event->event === PasswordPolicyAccountEvent::PasswordChangeRequired
            && $event->details === ['reason' => 'compromised']
            && ! $event->tellUser);
        Event::assertNotDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->tellUser && $event->event->isSecurityEvent());
    }

    public function test_the_page_tells_why_until_the_password_changes(): void
    {
        $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);
        app(Login::class)(['login' => 'jane@example.com', 'password' => 'password123']);

        $this->get('/change-password')->assertSee('change-password compromised');

        $this->compromised = false;
        app(ChangePassword::class)(['password' => 'A-new-safe-password-1', 'password_confirmation' => 'A-new-safe-password-1']);

        $this->assertNull(PasswordPolicyPlugin::get()->getPasswordChangeReason());
    }

    public function test_signing_in_again_tells_why_although_it_was_already_required(): void
    {
        Event::fake([AccountEventRecorded::class]);
        $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);
        app(Login::class)(['login' => 'jane@example.com', 'password' => 'password123']);
        Guardian::auth()->logout();
        session()->flush();

        app(Login::class)(['login' => 'jane@example.com', 'password' => 'password123']);

        $this->assertSame('compromised', PasswordPolicyPlugin::get()->getPasswordChangeReason());
        $this->assertCount(1, Event::dispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user) && $event->event === PasswordPolicyAccountEvent::PasswordChangeRequired));
    }

    public function test_a_safe_password_is_asked_about_once(): void
    {
        $this->compromised = false;
        $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('a-safe-password')]);

        app(Login::class)(['login' => 'jane@example.com', 'password' => 'a-safe-password']);
        app(Login::class)(['login' => 'jane@example.com', 'password' => 'a-safe-password']);

        $this->assertSame(1, $this->asked);
        $this->assertNull($user->fresh()->password_change_required_at);
    }

    public function test_a_new_password_from_a_breach_is_refused(): void
    {
        $validator = Validator::make(['password' => 'password123', 'password_confirmation' => 'password123'], ChangePassword::rules());

        $this->assertSame(['password'], array_keys($validator->errors()->toArray()));
        $this->assertSame(1, $this->asked);
    }

    #[WithFortresses('withoutIt')]
    public function test_a_new_password_is_not_asked_about_without_it(): void
    {
        $this->assertTrue(Validator::make(['password' => 'password123', 'password_confirmation' => 'password123'], ChangePassword::rules())->passes());
        $this->assertSame(0, $this->asked);
    }

    #[WithFortresses('withoutIt')]
    public function test_it_is_off_by_default(): void
    {
        $user = $this->createUser(['email' => 'jane@example.com', 'password' => Hash::make('password123')]);

        app(Login::class)(['login' => 'jane@example.com', 'password' => 'password123']);

        $this->assertSame(0, $this->asked);
        $this->assertNull($user->fresh()->password_change_required_at);
    }

    public function test_laravels_verifier_is_asked_and_a_failure_is_safe(): void
    {
        $this->app->forgetInstance(UncompromisedVerifier::class);
        $hash = strtoupper(sha1('password123'));
        Http::fake([
            'api.pwnedpasswords.com/range/'.substr($hash, 0, 5) => Http::response(substr($hash, 5).':42'),
            '*' => Http::response('', 500),
        ]);

        $this->assertTrue(app(CompromisedPasswords::class)->isCompromised($this->createUser(), 'password123'));
        $this->assertFalse(app(CompromisedPasswords::class)->isCompromised($this->createUser(), 'another-password'));
    }

    public function test_a_failure_is_not_kept_as_safe(): void
    {
        $this->app->forgetInstance(UncompromisedVerifier::class);
        Http::fake(['*' => Http::response('', 500)]);
        $user = $this->createUser();

        $this->assertFalse(app(CompromisedPasswords::class)->isCompromised($user, 'password123'));
        $this->assertFalse(app(CompromisedPasswords::class)->isCompromised($user, 'password123'));

        Http::assertSentCount(2);
    }

    public function test_a_safe_answer_from_have_i_been_pwned_is_kept(): void
    {
        $this->app->forgetInstance(UncompromisedVerifier::class);
        Http::fake(['*' => Http::response('0000000000000000000000000000000000A:0')]);
        $user = $this->createUser();

        $this->assertFalse(app(CompromisedPasswords::class)->isCompromised($user, 'password123'));
        $this->assertFalse(app(CompromisedPasswords::class)->isCompromised($user, 'password123'));

        Http::assertSentCount(1);
    }
}
