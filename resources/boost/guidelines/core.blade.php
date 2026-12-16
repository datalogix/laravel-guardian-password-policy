## Laravel Guardian Password Policy

`datalogix/laravel-guardian-password-policy` adds forced password changes, expiring passwords, password history and breached password checks to a Guardian fortress.

- Add it per fortress with `->plugin(PasswordPolicyPlugin::make(...))` and run `php artisan migrate`. The fortress needs `passwordConfirmation()` (every preset has it).
- Force a change with `PasswordPolicyPlugin::get()->requirePasswordChange($user)` or `php artisan guardian:require-password-change jane@example.com` (`--all`, `--id`, `--fortress=`); `requireWhen` adds conditions of the application.
- `passwordExpireDays`, `history` (refuse the last N), `requireWhenCompromised: true` (Have I Been Pwned; `compromisedFailClosed: true` refuses a new password the service couldn't check). Use the `NotCompromised` rule in the application's own forms.
- It is the `password-change` logged-in requirement, sending users to `/change-password`: the application's own routes check it with Guardian's `getAuthenticatedMiddleware()`.

@verbatim
```php
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

Fortress::make()->product()->default()->plugin(PasswordPolicyPlugin::make(history: 3, passwordExpireDays: 90, requireWhenCompromised: true));
```
@endverbatim
