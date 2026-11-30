<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * 1.2: `status_by_id` (who changed a finding) is typed after the user model, so UUID / ULID / string users are
 * recorded too: an integer key stays a bigint, HasUlids → char(26), HasUuids → uuid, any other string key →
 * varchar(64) (the same rule as the create migration).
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

        $kind = $this->keyKind(new $model);

        if ($kind === 'int' || !$this->isInteger($table)) {
            return;
        }

        $db = Schema::getConnection();

        if ($db->getDriverName() === 'pgsql' && $kind !== 'ulid') {
            // PostgreSQL has no cast from bigint to uuid (Blueprint::change() fails), so the type is changed with an
            // explicit USING. An integer here never was the key of a UUID user (such a key was not stored), so it is
            // not kept; status_by_label still names who it was. A plain string key keeps the digits as text.
            $grammar = $db->getQueryGrammar();
            $column = $grammar->wrap('status_by_id');

            $db->statement(sprintf(
                'alter table %s alter column %s type %s',
                $grammar->wrapTable($table),
                $column,
                $kind === 'uuid' ? 'uuid using null' : "varchar(64) using {$column}::text",
            ));

            return;
        }

        if ($kind === 'uuid' && $this->isMaria($db)) {
            // MariaDB 10.7+ (the `mariadb` driver) has a native uuid type and refuses to change an integer column to it,
            // even when every value is NULL. An integer here never was the key of a UUID user (see above), so it is
            // cleared, and the column goes through char(36) on its way to uuid.
            $db->table($table)->whereNotNull('status_by_id')->update(['status_by_id' => null]);

            Schema::table($table, function (Blueprint $blueprint): void {
                $blueprint->char('status_by_id', 36)->nullable()->change();
            });
        }

        Schema::table($table, function (Blueprint $blueprint) use ($kind): void {
            $column = match ($kind) {
                'ulid' => $blueprint->ulid('status_by_id'),
                'uuid' => $blueprint->uuid('status_by_id'),
                default => $blueprint->string('status_by_id', 64),
            };

            $column->nullable()->change();
        });
    }

    public function down(): void
    {
        // UUID / ULID / string keys would not survive the way back; leave the column as it is.
    }

    /**
     * @return 'int'|'string'|'ulid'|'uuid'
     */
    private function keyKind(Model $user): string
    {
        if (in_array($user->getKeyType(), ['int', 'integer'], true)) {
            return 'int';
        }

        $traits = class_uses_recursive($user);

        return match (true) {
            isset($traits[HasUlids::class]) => 'ulid',
            isset($traits[HasUuids::class]) => 'uuid',
            default => 'string',
        };
    }

    /**
     * The `mariadb` driver, or the `mysql` driver connected to a MariaDB server.
     */
    private function isMaria(Connection $db): bool
    {
        return $db instanceof MySqlConnection && $db->isMaria();
    }

    private function isInteger(string $table): bool
    {
        return in_array(strtolower(Schema::getColumnType($table, 'status_by_id')), ['integer', 'int', 'bigint', 'int8', 'int4'], true);
    }
};
