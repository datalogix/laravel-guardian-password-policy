<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature;

test('the password change migration is not loaded without the feature', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->not->toContain('add_password_change_column_to_users_table');
});
