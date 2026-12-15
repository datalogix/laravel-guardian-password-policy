<?php

namespace Datalogix\GuardianPasswordPolicy\Tests\Feature\Auth;

use Datalogix\Guardian\Testing\Fixtures\SoftDeletingUser;
use Datalogix\GuardianPasswordPolicy\Tests\Concerns\KeepsOldPasswords;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(KeepsOldPasswords::class);

defineEnvironment(function ($app) {
    $app['config']->set('auth.providers.users.model', SoftDeletingUser::class);
});

beforeEach(function () {
    Schema::table('users', fn (Blueprint $table) => $table->softDeletes());
});

function softDeletingUserWithOldPasswords(): SoftDeletingUser
{
    $user = SoftDeletingUser::create(['name' => 'Jane', 'email' => 'jane@example.com', 'password' => Hash::make('secret')]);
    test()->keptAbout($user);

    return $user;
}

test('a soft deleted user loses its old passwords only', function () {
    $user = softDeletingUserWithOldPasswords();

    $user->delete();

    expect(DB::table('guardian_password_histories')->count())->toBe(0);
});

test('a force deleted user is forgotten', function () {
    $user = softDeletingUserWithOldPasswords();

    $user->forceDelete();

    expect(DB::table('guardian_password_histories')->count())->toBe(0);
});

test('a deletion rolled back forgets nothing', function () {
    $user = softDeletingUserWithOldPasswords();

    DB::beginTransaction();
    $user->forceDelete();
    DB::rollBack();

    expect(DB::table('guardian_password_histories')->count())->toBe(1);
});
