# Password policy

> Password policy for [Laravel Guardian](https://github.com/datalogix/laravel-guardian): forced password changes, expiring passwords, password history and breached password checks.

## Installation

```bash
composer require datalogix/laravel-guardian-password-policy
php artisan migrate
```

The column of the forced change is migrated by default (`column`); the password history table comes with `history`, and the `password_changed_at` column with `passwordExpireDays`: run `php artisan migrate` again after turning one on.

```php
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;

Fortress::make()->product()->default()->plugin(PasswordPolicyPlugin::make());
```

- The fortress needs `passwordConfirmation()`, which every preset has: without it, a `PasswordConfirmationConfigurationException` is thrown.
- With `column: false`, `requireWhen` or `passwordExpireDays` is needed, and `requireWhenCompromised` can't be used: otherwise, a `PasswordChangeConfigurationException` is thrown.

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

`--fortress=admin` marks the users of another fortress. In code, `requiresPasswordChange($user)` tells whether a user must change it, and `clearedPasswordChangeColumn($user)` gives what undoes it (`null` when the model has no such column):

```php
$user->forceFill(PasswordPolicyPlugin::get()->clearedPasswordChangeColumn($user) ?? [])->save();
```

- The user is sent to `/change-password` after logging in and from every logged-in page (a JSON request gets a 403). The requirement is named `password-change`, placed before `email-verification`: your own routes check it with [`getAuthenticatedMiddleware()`](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#routes-of-the-application), and `getAuthenticatedMiddleware(allowing: ['password-change'])` lets a route through.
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

The change is required while `requireWhen` returns exactly `true`: make it return something else once the password changes, like the listener below does.

```php
use Datalogix\Guardian\Events\PasswordChanged;
use Illuminate\Support\Facades\Event;

PasswordPolicyPlugin::make(requireWhen: fn ($user, $fortress) => $user->is_temporary_password)

Event::listen(PasswordChanged::class, fn (PasswordChanged $event) => $event->user->forceFill(['is_temporary_password' => false])->save());
```

With `column: false` there is no column for it, and `requirePasswordChange()` throws a `PasswordChangeConfigurationException`.

## Expiring passwords

```php
PasswordPolicyPlugin::make(passwordExpireDays: 90)
```

- It is checked only on logging in with the password. Users logging in another way, like with a provider, are never asked.
- Once a login finds it expired, the change is kept in the column, without an account event: a browser remembered with "remember me" that comes back in a new session is sent to the page too, like any other login of the user until the password changes. With `column: false`, only the session of that login is.
- The age counts from `password_changed_at`, filled on saving a user model with a new password, by your own code too. The users already there get the time of the migration.
- Writes that skip the model, like a bulk insert, don't fill it. A user without it counts from `created_at`.
- An expired password records no account event.

## Breached passwords

```php
PasswordPolicyPlugin::make(requireWhenCompromised: true)
```

- Logging in with a password found in [Have I Been Pwned](https://haveibeenpwned.com/Passwords) requires a new one. The service only gets the first 5 characters of its SHA-1 hash.
- A new password found there is refused: on registering in a fortress with the option, and on changing or resetting it in any fortress of a user who can access one with the option.
- When the service fails or takes too long, the password is accepted, and checked again on the next login. One found safe isn't checked again for 30 days.
- `compromisedFailClosed: true` refuses instead a new password that couldn't be checked, telling the user to try again later. Logging in still takes it as safe: the password typed was right, and refusing it would lock every user out while the service is down.
- Have I Been Pwned is given 5 seconds at most. To ask another service, bind your own `Illuminate\Contracts\Validation\UncompromisedVerifier`: it takes its own time.
- It needs the column: it can't be used with `column: false`.

The `Datalogix\GuardianPasswordPolicy\Rules\NotCompromised` rule checks the passwords of your own forms the same way, and accepts the password when the service fails: `new NotCompromised(failClosed: true)` refuses it.

## Password history

`history: 3` refuses the current password and the 3 before it, on every change and reset through Guardian.

- The fortresses of a user share the history, and each of their limits applies, even in a fortress without the plugin.
- A password your own code saves isn't checked, but the one it replaces is kept.
- Without the table, changing or resetting a password fails rather than accept any.
- Only hashes are kept. They go with the user at once, even a soft deleted one (see [deleted users](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#deleted-users)). The data export tells only how many there are (`previous_passwords`, in the `password-policy` section).

## Options

| Option                   | Default | Description                                                                                                                                                                  |
| ------------------------ | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `changePassword`         | `true`  | `false` turns the page off, and the plugin with it                                                                                                                           |
| `changePassword…`        |         | [The options of a page](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#the-options-of-a-page); `changePasswordMaxAttempts` is `5` a minute per user |
| `requireWhen`            | none    | A closure given the user and the fortress, `true` to require a change ([on a condition of your own](#on-a-condition-of-your-own))                                            |
| `column`                 | `true`  | Keeps the required changes in a column of the users table                                                                                                                    |
| `history`                | `false` | How many previous passwords are refused ([password history](#password-history))                                                                                              |
| `requireWhenCompromised` | `false` | Requires a change of a password found in data breaches, and refuses a new one ([breached passwords](#breached-passwords))                                                    |
| `compromisedFailClosed`  | `false` | Refuses a new password when the breached password check can't be done ([breached passwords](#breached-passwords))                                                            |
| `passwordExpireDays`     | `false` | Days a password lasts ([expiring passwords](#expiring-passwords))                                                                                                            |

## Pages

| Key               | Path               | Route name             | Livewire component | Inertia page              |
| ----------------- | ------------------ | ---------------------- | ------------------ | ------------------------- |
| `change-password` | `/change-password` | `auth.password.change` | `ChangePassword`   | `Guardian/ChangePassword` |

The page where a user required to change the password chooses a new one. It isn't listed among the pages of a logged-in user. `PasswordPolicyPlugin::get()->getChangePasswordUrl()` gives its URL.

## Account events

| Value                      | Case                                                 | Security event | Details                                             |
| -------------------------- | ---------------------------------------------------- | -------------- | --------------------------------------------------- |
| `password_change_required` | `PasswordPolicyAccountEvent::PasswordChangeRequired` | Yes            | `reason`, when given: `compromised` or one of yours |

It is kept by default but not sent by default, as the application causes it (see [account events](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#account-events) and [security events](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#security-events)). A breached password, `alert: false` and `logoutEverywhere()` only record it, without telling the user. The [notifications plugin](https://github.com/datalogix/laravel-guardian-notifications/blob/main/docs/notifications.md) sends them to the user.

## Configuration

| Key                                   | Default                       |                                                               |
| ------------------------------------- | ----------------------------- | ------------------------------------------------------------- |
| `columns.password_change_required_at` | `password_change_required_at` | A timestamp or a boolean: it may be a column you already have |
| `columns.password_changed_at`         | `password_changed_at`         | A timestamp                                                   |
| `tables.password_histories`           | `guardian_password_histories` | On the `guardian.database_connection`                         |

Don't rename them after migrating: the rollback reads these names. On SQLite and SQL Server, rolling back leaves the columns in the users table.

## Publishing

It publishes with [the tags of Guardian](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#publishing), plus `guardian-password-policy-config` and `guardian-password-policy-lang`.
