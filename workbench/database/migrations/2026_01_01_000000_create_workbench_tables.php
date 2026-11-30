<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Workbench\App\Models\User;

return new class extends Migration
{
    public function up(): void
    {
        // FILAMENT_SECURITY_SCANNER_TEST_USER_KEY=uuid: the suite runs with UUID user keys.
        $uuid = User::usesUuidKeys();

        // `testbench workbench:build` brings its own users table; the demo wants `is_active`.
        Schema::dropIfExists('users');
        Schema::create('users', function (Blueprint $table) use ($uuid): void {
            $uuid ? $table->uuid('id')->primary() : $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password');
            $table->boolean('is_active')->default(true);
            $table->rememberToken();
            $table->timestamps();
        });

        Schema::dropIfExists('notifications');
        Schema::create('notifications', function (Blueprint $table) use ($uuid): void {
            $table->uuid('id')->primary();
            $table->string('type');
            $uuid ? $table->uuidMorphs('notifiable') : $table->morphs('notifiable');
            $table->text('data');
            $table->timestamp('read_at')->nullable();
            $table->timestamps();
        });
    }
};
