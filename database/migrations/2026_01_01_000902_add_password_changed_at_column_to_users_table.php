<?php

use Datalogix\Guardian\Support\Database\GuardianColumns;
use Datalogix\Guardian\Support\Database\UserTables;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\ColumnDefinition;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        $column = $this->column();

        $tables = UserTables::of(__FILE__);

        // Fail on a missing table, or the migration would be marked as run without the column.
        UserTables::ensureExist($tables);

        foreach ($tables as [$connection, $tableName]) {
            $schema = Schema::connection($connection);

            if ($schema->hasColumn($tableName, $column)) {
                continue;
            }

            $schema->table($tableName, fn (Blueprint $table): ColumnDefinition => GuardianColumns::mark($table->timestamp($column)->nullable()));

            // The passwords of the users already there count from now: none expires on the day of the deploy.
            if (! $schema->getConnection()->pretending()) {
                $schema->getConnection()->table($tableName)->update([$column => now()]);
            }
        }
    }

    public function down(): void
    {
        $column = $this->column();

        foreach (UserTables::of(__FILE__) as [$connection, $tableName]) {
            $schema = Schema::connection($connection);

            if ($schema->hasTable($tableName) && GuardianColumns::marked($schema, $tableName, [$column]) !== []) {
                $schema->table($tableName, fn (Blueprint $table) => $table->dropColumn($column));
            }
        }
    }

    protected function column(): string
    {
        return config('guardian-password-policy.columns.password_changed_at') ?? 'password_changed_at';
    }
};
