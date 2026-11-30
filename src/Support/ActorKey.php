<?php

declare(strict_types=1);

namespace Asignua\FilamentSecurityScanner\Support;

use Asignua\FilamentSecurityScanner\Models\SecurityFinding;
use Illuminate\Support\Facades\Schema;
use Throwable;

/**
 * The key of the user who changed a finding, as `status_by_id` can hold it. The column follows the user model
 * (bigint, UUID or ULID); an install from before 1.2 with UUID / ULID users may still have a bigint column there
 * until the upgrade migration ran, and then a string key is left out (the label still names the user) instead of
 * reaching the integer column.
 */
final class ActorKey
{
    private static ?bool $integerColumn = null;

    public static function of(mixed $id): int|string|null
    {
        if (is_int($id)) {
            return $id;
        }

        if (!is_string($id)) {
            return null;
        }

        $id = trim($id);

        if ($id === '' || strlen($id) > 64) {
            return null;
        }

        // A canonical integer ("0", "42", up to PHP_INT_MAX; not "007") is an integer key.
        if (preg_match('/^(0|[1-9]\d*)$/', $id) === 1 && is_int($int = filter_var($id, FILTER_VALIDATE_INT))) {
            return $int;
        }

        return self::integerColumn() ? null : $id;
    }

    public static function integerColumn(): bool
    {
        if (self::$integerColumn === null) {
            try {
                $finding = new SecurityFinding;
                $type = strtolower(Schema::connection($finding->getConnectionName())->getColumnType($finding->getTable(), 'status_by_id'));
            } catch (Throwable) {
                return true;
            }

            self::$integerColumn = in_array($type, ['integer', 'int', 'bigint', 'int8', 'int4', 'smallint', 'mediumint', 'tinyint'], true);
        }

        return self::$integerColumn;
    }

    public static function forget(): void
    {
        self::$integerColumn = null;
    }
}
