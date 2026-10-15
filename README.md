# Laravel Guardian Password Policy

> Password policy for [Laravel Guardian](https://github.com/datalogix/laravel-guardian): forced password changes, password history and breached password checks.

## Installation

```bash
composer require datalogix/laravel-guardian-password-policy
```

Add the plugin to each fortress that has the policy, and run the migrations:

```php
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

Guardian::registerFortress(Fortress::make()->basic()->default()->plugin(PasswordPolicyPlugin::make(history: 3)));
```

```bash
php artisan migrate
```

Its options are the named arguments of `make()`. `PasswordPolicyPlugin::get()` is the plugin of the current fortress, and `PasswordPolicyPlugin::for($fortress)` the one of a given fortress. `configure()` changes its options later, with the same arguments: only those passed change.

## Forced password change

The plugin makes a signed-in user choose a new password before going on, without asking for the current one. Mark the users who must change it (it fills the `password_change_required_at` column the migration adds):

```php
PasswordPolicyPlugin::get()->requirePasswordChange($user);
PasswordPolicyPlugin::get()->requirePasswordChange($user, alert: false); // without telling the user
```

Or from the terminal, by e-mail (the identifier of the fortress) or with `--id` by key:

```bash
php artisan guardian:require-password-change jane@example.com john@example.com
php artisan guardian:require-password-change 1 2 3 --id
php artisan guardian:require-password-change --all              # every user, after confirming
php artisan guardian:require-password-change --all --clear      # undo it
```

Pass `--fortress=admin` for the users of another fortress, and `--force` to skip the question of `--all`. It records the `password_change_required` [security event](#security-events), which a plugin sending security events can tell the user by e-mail. It is off there by default: `--all` e-mails every user only once you turn it on. `alert: false` skips telling the user for one call (`tellUser: false`), still recording the event, kept in the account activity when the activity plugin is installed.

`requirePasswordChange()` throws a `PasswordChangeConfigurationException` on a fortress whose page is off, or without the column: nothing would send the user to the page.

After signing in they are sent to `/change-password` (`PasswordPolicyPlugin::get()->passwordChangeUrl()`), and the signed-in pages of the fortress and its `authenticatedRoutes()` send them there too. Add `PasswordPolicyPlugin::get()->getPasswordChangeMiddleware()` to your own authenticated routes. Once changed, the column is cleared, their other sessions are signed out, and a `PasswordChanged` event is dispatched. A password reset, or a password chosen any other way, clears the column too. Once changed, the `password_changed` security event tells users with an e-mail.

To require it on other conditions too, like an expired password, use `requireWhen`, which gets the user and the fortress. It must stop returning `true` once the password changes, so update what it reads on the `PasswordChanged` event:

```php
PasswordPolicyPlugin::make(requireWhen: fn ($user, $fortress) => $user->password_changed_at?->lt(now()->subDays(90)))
```

Without the column (no migration, and `requirePasswordChange()` is not available), `requireWhen` alone decides. Without either, the fortresses can't be validated: nobody would be asked.

```php
PasswordPolicyPlugin::make(requireWhen: fn ($user) => $user->must_change_password, column: false)
```

To use a column you already have, set `guardian-password-policy.column`. A timestamp column is cleared with `null`, a boolean one with `false`.

### Signing a user out everywhere

To also make an account taken over choose a new password, in a single security alert (the event of signing out tells it; `password_change_required` is only kept):

```php
PasswordPolicyPlugin::get()->signOutEverywhere($user, requirePasswordChange: true);
```

```bash
php artisan guardian:require-password-change jane@example.com --sign-out
```

## Breached passwords

Require a new password from users who sign in with one that appeared in data breaches (its `password_change_required` event is only kept, not told: the page tells them). It needs the column:

```php
PasswordPolicyPlugin::make(requireWhenCompromised: true)
```

Signing in with the password asks [Have I Been Pwned](https://haveibeenpwned.com/Passwords), which only gets the first 5 characters of its SHA-1 hash. A password found safe is not asked about again for 30 days. When the service fails, or doesn't answer within 5 seconds, the password is taken as safe and asked about again on the next sign-in: it never keeps anyone out. The recorded event tells why it was required (shown in the account activity when the activity plugin is installed), and the new password, wherever it is chosen, must not appear in breaches either. To ask another service, bind your own `Illuminate\Contracts\Validation\UncompromisedVerifier`.

To check a password of your own forms the same way, use the `NotCompromised` rule:

```php
use Datalogix\GuardianPasswordPolicy\Rules\NotCompromised;

$request->validate(['password' => ['required', new NotCompromised]]);
```

## Password history

To refuse the previous passwords too, keep a history of them (it adds the `password_histories` table, `guardian-password-policy.table`). The new password can't be the current one or any of the last 3:

```php
PasswordPolicyPlugin::make(history: 3)
```

A password reset and the password update page of the same fortress check and add to the history too. Fortresses of the same user model share it, keeping as many passwords as the largest `history` among them. Without the table, changing or resetting the password fails instead of accepting any password.

The data export of a user tells how many previous passwords are kept (`previous_passwords`), never the hashes. When a user is deleted, or soft deleted, its previous passwords go at once.

## Security events

Requiring a new password records the `password_change_required` account event (`PasswordPolicyAccountEvent::PasswordChangeRequired`, dispatched with `AccountEventRecorded`) with the `reason` it was required for in its details, like `compromised`: kept in the account activity when the activity plugin is installed.

It is a security event, one that changes the security of the account: a plugin sending security events tells the user of it. It is off there by default, as the application tells of what it does itself: turn it on there, by its case or its value.

## Pages

| Key | Livewire component | Inertia page |
| --- | --- | --- |
| `change-password` | `ChangePassword` | `Guardian/ChangePassword` |

Its route, response, limit and layout are `routeAction`, `routeSlug`, `routeName`, `response`, `maxAttempts` and `layout`.

The plugin publishes with the tags of Guardian, so publishing those of Guardian brings its files too: `guardian-views` (Livewire views), `guardian-inertia-vue` and `guardian-inertia-react` (Inertia pages) and `guardian-migrations`. Its config and translations have tags of their own:

```bash
php artisan vendor:publish --tag=guardian-password-policy-config
php artisan vendor:publish --tag=guardian-password-policy-lang
```

Don't rename the column or the table after migrating: the rollback reads these names. The translations go to `lang/vendor/guardian-password-policy`. It ships a Brazilian Portuguese one.

## Testing

```bash
composer test
```

During development, the core is installed from `../laravel-guardian` through a path repository.
