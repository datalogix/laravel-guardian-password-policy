<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\UpdatePassword;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;

class UpdatePasswordActionTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->passwordUpdate()];
    }

    protected function signIn(array $attributes = [])
    {
        $user = $this->createUser(['password' => Hash::make('current-password-123'), ...$attributes]);
        $this->actingAs($user);

        return $user;
    }

    protected function update(string $password = 'new-password-123', string $current = 'current-password-123'): void
    {
        app(UpdatePassword::class)([
            'current_password' => $current,
            'password' => $password,
            'password_confirmation' => $password,
        ]);
    }

    protected function errorsOf(callable $callback): array
    {
        try {
            $callback();
        } catch (ValidationException $exception) {
            return $exception->errors();
        }

        $this->fail('No validation error was thrown.');
    }

    public function test_it_follows_the_password_history(): void
    {
        Guardian::getCurrentOrDefaultFortress()->plugin(PasswordPolicyPlugin::make(history: 2));
        $this->signIn();

        $this->update('second-password-123');
        $errors = $this->errorsOf(fn () => $this->update('current-password-123', 'second-password-123'));

        $this->assertSame([__('You used this password recently. Choose another one.')], $errors['password']);
    }

    public function test_it_counts_as_the_change_the_fortress_asked_for(): void
    {
        Guardian::getCurrentOrDefaultFortress()->plugin(PasswordPolicyPlugin::make());
        $user = $this->signIn(['password_change_required_at' => now()]);

        $this->update();

        $this->assertNull($user->fresh()->password_change_required_at);
    }
}
