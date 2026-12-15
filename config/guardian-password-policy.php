<?php

return [

    /**
     * 🗂️ Columns.
     *
     * The columns of the users table, added by the migrations of the plugin.
     *
     * - `password_change_required_at` – A timestamp or boolean: when set, the user chooses a new password after
     *   logging in. Cleared (`null` or `false`) once changed.
     * - `password_changed_at` – A timestamp: when the password was last changed, for `passwordExpireDays`.
     *   Filled with the time of the migration for the users already there.
     *
     * Don't rename them after migrating: the rollback reads these names.
     */
    'columns' => [
        'password_change_required_at' => 'password_change_required_at',
        'password_changed_at' => 'password_changed_at',
    ],

    /**
     * 📋 Tables.
     *
     * On the `guardian.database_connection`.
     *
     * - `password_histories` – The previous passwords, hashed.
     *
     * Don't rename them after migrating: the rollback reads these names.
     */
    'tables' => [
        'password_histories' => 'guardian_password_histories',
    ],

];
