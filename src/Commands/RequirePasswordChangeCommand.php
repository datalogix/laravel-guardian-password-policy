<?php

namespace Datalogix\GuardianPasswordPolicy\Commands;

use Datalogix\Guardian\Commands\Concerns\FindsUsers;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPasswordPolicy\PasswordPolicyPlugin;
use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Symfony\Component\Console\Attribute\AsCommand;

#[AsCommand(name: 'guardian:require-password-change')]
class RequirePasswordChangeCommand extends Command
{
    use FindsUsers;

    protected $description = 'Make users choose a new password the next time they sign in';

    protected $signature = 'guardian:require-password-change
        {users?* : The identifiers of the users (e-mail, username...), or their keys with --id}
        {--fortress= : The fortress whose users to mark (defaults to the default fortress)}
        {--id : Find the users by their key instead of their identifier}
        {--all : Mark every user of the fortress}
        {--clear : Remove the requirement instead}
        {--sign-out : Also sign them out everywhere, told in a single security alert}
        {--force : Skip the confirmation asked for --all}';

    public function handle(): int
    {
        $fortress = Guardian::getFortress($this->option('fortress'));
        $users = (array) $this->argument('users');

        if (! $fortress->hasPlugin(PasswordPolicyPlugin::class) || ! PasswordPolicyPlugin::for($fortress)->usesPasswordChangeColumn()) {
            $this->error("The [{$fortress->getId()}] fortress does not store the password change on a column: enable `->plugin(PasswordPolicyPlugin::make())` and keep `column: true`.");

            return static::FAILURE;
        }

        $model = $fortress->authModelClass();

        if ($this->option('clear') && $this->option('sign-out')) {
            $this->error('Pass either --clear or --sign-out, not both.');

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

    protected function markUsers(Fortress $fortress, array $values): int
    {
        [$users, $missing] = $this->findUsers($fortress, $values);
        $count = 0;

        foreach ($users as $user) {
            $count += (int) $this->mark($fortress, $user);
        }

        $this->report($count);

        return $this->warnMissing($missing);
    }

    /**
     * Whether the user changed: one already marked keeps the date it was marked on.
     */
    protected function mark(Fortress $fortress, Model $user): bool
    {
        $plugin = PasswordPolicyPlugin::for($fortress);
        $clear = (bool) $this->option('clear');
        $required = $plugin->passwordChangeColumnRequiresIt($user);

        if ($this->option('sign-out')) {
            $plugin->signOutEverywhere($user, requirePasswordChange: ! $required);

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
        $this->info($this->option('clear')
            ? "Removed the password change requirement from {$count} user(s)."
            : "{$count} user(s) must now change the password.");
    }
}
