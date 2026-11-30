<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * 1.2: `status_by_id` (who changed a finding) is typed after the user model, so UUID / ULID users are recorded too.
 *
 * Installs from 1.2 on create the column that way already. On an older install the column is a bigint: it is changed
 * ONLY when the user model is not keyed by an integer (until then a UUID user was simply not recorded, only the
 * label). With integer users this does nothing, so the schema of existing installs stays exactly as it is.
 */
return new class extends Migration
{
    public function up(): void
    {
        $table = (string) config('security-scanner.tables.prefix', '').'security_findings';
        $model = config('auth.providers.users.model');

        if (!is_string($model) || !is_subclass_of($model, Model::class) || !Schema::hasTable($table)) {
            return;
        }

        $user = new $model;

        if (in_array($user->getKeyType(), ['int', 'integer'], true) || !$this->isInteger($table)) {
            return;
        }

        Schema::table($table, function (Blueprint $blueprint) use ($user): void {
            $blueprint->foreignIdFor($user, 'status_by_id')->nullable()->change();
        });
    }

    public function down(): void
    {
        // UUID / ULID keys would not survive the way back; leave the column as it is.
    }

    private function isInteger(string $table): bool
    {
        return in_array(strtolower(Schema::getColumnType($table, 'status_by_id')), ['integer', 'int', 'bigint', 'int8', 'int4'], true);
    }
};
