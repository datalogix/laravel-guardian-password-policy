<?php

return [

    /**
     * 🔐 User Column.
     *
     * A timestamp or boolean: when set, the user chooses a new password after signing in. Cleared (`null` or
     * `false`) once changed. Don't rename it after migrating: the rollback reads this name.
     */
    'column' => 'password_change_required_at',

    /**
     * 📋 History Table.
     *
     * The previous passwords, hashed, on the `guardian.database_connection`. Don't rename it after migrating.
     */
    'table' => 'password_histories',

];
