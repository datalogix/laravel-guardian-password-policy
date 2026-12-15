<?php

namespace Datalogix\GuardianPasswordPolicy\Commands;

use Datalogix\Guardian\Commands\Concerns\FindsUsers;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Console\Command;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'guardian:require-password-change')]
class RequirePasswordChangeCommand extends Command
{
    use FindsUsers;

    protected $description = 'Make users choose a new password the next time they log in';

    /**
     * The users logged out everywhere by --logout, marked or already marked.
     */
    protected int $loggedOut = 0;

    protected $signature = 'guardian:require-password-change
        {users?* : The identifiers of the users (e-mail, username...), or their keys with --id}
        {--fortress= : The fortress whose users to mark (defaults to the default fortress)}
        {--id : Find the users by their key instead of their identifier}
        {--all : Mark every user of the fortress}
        {--clear : Remove the requirement instead}
        {--logout : Also log them out everywhere, told in a single security alert}
        {--force : Skip the confirmation asked for --all}';

    public function handle(): int
    {
        $fortress = Guardian::getFortress($this->option('fortress'));
        $users = (array) $this->argument('users');

        if (! PasswordPolicyPlugin::tryFor($fortress)?->usesPasswordChangeColumn()) {
            $this->error("The [{$fortress->getId()}] fortress does not store the password change on a column: enable `->plugin(PasswordPolicyPlugin::make())` and keep `column: true`.");

            return static::FAILURE;
        }

        $model = $fortress->getUserModelClass();

        if ($this->option('clear') && $this->option('logout')) {
            $this->error('Pass either --clear or --logout, not both.');

            return static::FAILURE;
        }

        if ($users === [] && ! $this->option('all')) {
            $this->error('Pass the users to mark, or --all to mark every one of them.');

            return static::FAILURE;
        }

        if ($users !== [] && $this->option('all')) {
            $this->error('Pass either the users or --all, not both.');

            return static::FAILURE;
        }

        if ($this->option('all') && ! $this->option('force') && ! $this->confirm($this->option('clear')
            ? "Remove the requirement from every user of the [{$fortress->getId()}] fortress?"
            : "Make every user of the [{$fortress->getId()}] fortress change the password?")) {
            return static::FAILURE;
        }

        return $this->option('all')
            ? $this->markAll($fortress, $model::query())
            : $this->markUsers($fortress, $users);
    }

    /**
     * @param  Builder<Model&Authenticatable>  $query
     */
    protected function markAll(Fortress $fortress, Builder $query): int
    {
        $count = 0;

        foreach ($query->lazyById() as $user) {
            // With a model shared by fortresses, the users of another are theirs to mark.
            if ($fortress->canAccess($user)) {
                $count += (int) $this->mark($fortress, $user);
            }
        }

        $this->report($count);

        return static::SUCCESS;
    }

    /**
     * @param  array<int, string>  $values
     */
    protected function markUsers(Fortress $fortress, array $values): int
    {
        [$found, $missing] = $this->findUsers($fortress, $values);
        // It finds those the fortress keeps out too: with a model shared by fortresses, the users of another are theirs to mark.
        [$users, $others] = $found->partition(fn (Model $user): bool => $fortress->canAccess($user));
        $column = $this->option('id') ? null : $fortress->getIdentifierType()->value;
        $missing = [...$missing, ...$others->map(fn (Model $user): string => (string) ($column ? $user->getAttribute($column) : $user->getKey()))];
        $count = 0;

        foreach ($users as $user) {
            $count += (int) $this->mark($fortress, $user);
        }

        $this->report($count);

        $this->warnMissing($missing);

        return $missing === [] ? static::SUCCESS : static::FAILURE;
    }

    /**
     * Whether the user changed: one already marked keeps the date it was marked on.
     *
     * @param  Model&Authenticatable  $user
     */
    protected function mark(Fortress $fortress, Model $user): bool
    {
        $plugin = PasswordPolicyPlugin::for($fortress);
        $clear = (bool) $this->option('clear');
        $required = $plugin->passwordChangeColumnRequiresIt($user);

        if ($this->option('logout')) {
            $plugin->logoutEverywhere($user, requirePasswordChange: ! $required);
            $this->loggedOut++;

            return ! $required;
        }

        if ($required !== $clear) {
            return false;
        }

        if ($clear) {
            $user->forceFill($plugin->clearedPasswordChangeColumn($user))->save();
        } else {
            $plugin->requirePasswordChange($user);
        }

        return true;
    }

    protected function report(int $count): void
    {
        $this->info(match (true) {
            (bool) $this->option('clear') => "Removed the password change requirement from {$count} user(s).",
            (bool) $this->option('logout') => "Logged out {$this->loggedOut} user(s) everywhere and marked {$count} to change the password (those already marked keep their date).",
            default => "{$count} user(s) must now change the password.",
        });
    }
}
