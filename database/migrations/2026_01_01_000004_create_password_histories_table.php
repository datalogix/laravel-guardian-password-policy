<?php

use Datalogix\GuardianPasswordPolicy\Support\Auth\PasswordHistory;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function getConnection(): ?string
    {
        return app(PasswordHistory::class)->connectionName();
    }

    public function up(): void
    {
        $schema = Schema::connection($this->getConnection());
        $tableName = app(PasswordHistory::class)->table();

        if ($schema->hasTable($tableName)) {
            if (! $schema->hasColumns($tableName, ['authenticatable_type', 'authenticatable_id', 'password', 'created_at'])) {
                throw new RuntimeException(
                    "A [{$tableName}] table already exists but is missing columns Guardian expects. ".
                    'Rename or drop the pre-existing table so this migration can create its own.'
                );
            }

            return;
        }

        $schema->create($tableName, function (Blueprint $table) {
            $table->id();
            // A string: the keys of the user may be UUIDs or ULIDs, not only integers.
            $table->string('authenticatable_type');
            $table->string('authenticatable_id', 64);
            $table->index(['authenticatable_type', 'authenticatable_id'], 'guardian_password_history_authenticatable_idx');
            $table->string('password');
            $table->timestamp('created_at')->nullable();
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->dropIfExists(app(PasswordHistory::class)->table());
    }
};
