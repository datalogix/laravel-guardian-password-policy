<?php

namespace Datalogix\GuardianPasswordPolicy\Rules;

use Closure;
use Datalogix\GuardianPasswordPolicy\Support\Auth\CompromisedPasswords;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * Like Laravel's `uncompromised()`, but waiting 5 seconds at most for Have I Been Pwned, as logging in does.
 * The password is accepted when the service fails, unless `failClosed` refuses it.
 */
class NotCompromised implements ValidationRule
{
    public function __construct(protected bool $failClosed = false) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value)) {
            return;
        }

        $found = app(CompromisedPasswords::class)->lookup($value);

        if ($found === true) {
            $fail(__('The given :attribute has appeared in a data leak. Please choose a different :attribute.'));
        } elseif ($found === null && $this->failClosed) {
            $fail(__('The :attribute could not be checked against data leaks. Please try again later.'));
        }
    }
}
