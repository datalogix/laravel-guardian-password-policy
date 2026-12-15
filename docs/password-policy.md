# Password policy

Password policy for Laravel Guardian: forced password changes, expiring passwords, password history and breached password checks.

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
php artisan migrate # again after turning on `history` or `passwordExpireDays`
```

The fortress needs `passwordConfirmation()`, which every preset has.

## Forced password change

```php
PasswordPolicyPlugin::get()->requirePasswordChange($user);
PasswordPolicyPlugin::get()->requirePasswordChange($user, alert: false);    // without telling the user
PasswordPolicyPlugin::get()->requirePasswordChange($user, reason: 'audit'); // kept in the event
```

```bash
php artisan guardian:require-password-change jane@example.com john@example.com
php artisan guardian:require-password-change 1 2 3 --id
php artisan guardian:require-password-change --all         # asks first, unless --force
php artisan guardian:require-password-change --all --clear # undo it
```

`--fortress=admin` marks the users of another fortress.

- The user is sent to `/change-password` after logging in and from every logged-in page (a JSON request gets a 403). Your own routes check it with [`getAuthenticatedMiddleware()`](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#routes-of-the-application).
- The page asks to confirm the current password first, unless this session just logged in with it.
- The page tells why, after a login that found the password breached or expired. Only that user sees it, not another one logging in to the same session. A `reason` you give is only kept in the event.
- Changing it logs the other sessions out and dispatches `PasswordChanged`. Any password chosen through Guardian meets the requirement, in any fortress of the user. One your own code saves doesn't, so an admin can set a temporary password and require a change.
- **It doesn't end any session**: an attacker who is logged in and knows the password can choose the new one. For an account taken over, log it out everywhere too, in a single security alert:

```php
PasswordPolicyPlugin::get()->logoutEverywhere($user, requirePasswordChange: true);
```

```bash
php artisan guardian:require-password-change jane@example.com --logout
```

It logs out every user given and tells how many; those already marked keep the date they were marked on.

### On a condition of your own

`requireWhen` must return exactly `true` to require the change, and stop once the password changes:

```php
use Datalogix\Guardian\Events\PasswordChanged;
use Illuminate\Support\Facades\Event;

PasswordPolicyPlugin::make(requireWhen: fn ($user, $fortress) => $user->is_temporary_password)

Event::listen(PasswordChanged::class, fn (PasswordChanged $event) => $event->user->forceFill(['is_temporary_password' => false])->save());
```

With `column: false` there is no column for it, and `requirePasswordChange()` throws a `PasswordChangeConfigurationException`. `requireWhen` or `passwordExpireDays` is then needed.

## Expiring passwords

```php
PasswordPolicyPlugin::make(passwordExpireDays: 90)
```

- It is checked only on logging in with the password. Users logging in another way, like with a provider, are never asked.
- The age counts from `password_changed_at`, filled on saving a user model with a new password, by your own code too. The users already there get the time of the migration.
- Writes that skip the model, like a bulk insert, don't fill it. A user without it counts from `created_at`.

## Breached passwords

```php
PasswordPolicyPlugin::make(requireWhenCompromised: true)
```

- Logging in with a password found in [Have I Been Pwned](https://haveibeenpwned.com/Passwords) requires a new one. The service only gets the first 5 characters of its SHA-1 hash.
- A new password found there is refused: on registering in a fortress with the option, and on changing or resetting it in any fortress of a user who can access one with the option.
- When the service fails or takes over 5 seconds, the password is accepted, and checked again on the next login. One found safe isn't checked again for 30 days.
- It needs the column: it can't be used with `column: false`.
- To ask another service, bind your own `Illuminate\Contracts\Validation\UncompromisedVerifier`.

The `Datalogix\GuardianPasswordPolicy\Rules\NotCompromised` rule checks the passwords of your own forms.

## Password history

`history: 3` refuses the current password and the 3 before it, on every change and reset through Guardian.

- The fortresses of a user share the history, and each of their limits applies, even in a fortress without the plugin.
- A password your own code saves isn't checked, but the one it replaces is kept.
- Without the table, changing or resetting a password fails rather than accept any.
- Only hashes are kept. They are deleted with the user, soft deletes included. The data export tells only how many there are (`previous_passwords`).

## Options

| Option                   | Default | Description                                                                   |
| ------------------------ | ------- | ----------------------------------------------------------------------------- |
| `changePassword`         | `true`  | `false` turns the page off, and the plugin with it                            |
| `requireWhen`            | none    | A closure given the user and the fortress, `true` to require a change         |
| `column`                 | `true`  | Keeps the required changes in a column of the users table                     |
| `passwordExpireDays`     | `false` | Days a password lasts                                                         |
| `requireWhenCompromised` | `false` | Requires a change of a password found in data breaches, and refuses a new one |
| `history`                | `false` | How many previous passwords are refused                                       |

`changePasswordRouteSlug`, `changePasswordLayout`...: see [the options of a page](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#the-options-of-a-page). `changePasswordMaxAttempts` is 5 a minute per user.

| Config key of `guardian-password-policy` | Default                       |                                                               |
| ---------------------------------------- | ----------------------------- | ------------------------------------------------------------- |
| `columns.password_change_required_at`    | `password_change_required_at` | A timestamp or a boolean: it may be a column you already have |
| `columns.password_changed_at`            | `password_changed_at`         | A timestamp                                                   |
| `tables.password_histories`              | `guardian_password_histories` | On the `guardian.database_connection`                         |

Don't rename them after migrating: the rollback reads these names. On SQLite and SQL Server, rolling back leaves the columns in the users table.

## Pages

| Key               | Livewire component | Inertia page              |
| ----------------- | ------------------ | ------------------------- |
| `change-password` | `ChangePassword`   | `Guardian/ChangePassword` |

`PasswordPolicyPlugin::get()->getChangePasswordUrl()` gives its URL. The requirement is named `password-change`, placed before `email-verification`.

## Security events

| [Security event](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#security-events) | Details                                             | Told to the user                                  |
| ------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | ------------------------------------------------- |
| `password_change_required`                                                                              | `reason`, when given: `compromised` or one of yours | Only once turned on in the plugin that sends them |

A breached password, `alert: false` and `logoutEverywhere()` only record it, without telling the user.

## Documentation

- [Using a plugin](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#using-a-plugin)
- [Publishing](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#publishing): the tags of this plugin are `guardian-password-policy-config` and `guardian-password-policy-lang`
