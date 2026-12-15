<?php

namespace Datalogix\GuardianPasswordPolicy\Rules;

use Closure;
use Datalogix\GuardianPasswordPolicy\Support\Auth\CompromisedPasswords;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * Like Laravel's `uncompromised()`, but waiting 5 seconds at most for Have I Been Pwned, as logging in does.
 */
class NotCompromised implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (is_string($value) && app(CompromisedPasswords::class)->appearsInBreaches($value)) {
            $fail(__('The given :attribute has appeared in a data leak. Please choose a different :attribute.'));
        }
    }
}
