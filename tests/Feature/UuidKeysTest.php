<?php

declare(strict_types=1);

namespace Asignua\FilamentSecurityScanner\Tests\Feature;

use Asignua\FilamentSecurityScanner\Filament\Resources\Security\Pages\ListSecurityFindings;
use Asignua\FilamentSecurityScanner\Jobs\SecurityScanJob;
use Asignua\FilamentSecurityScanner\Support\ActorKey;
use Asignua\FilamentSecurityScanner\Tests\Concerns\MakesFindings;
use Asignua\FilamentSecurityScanner\Tests\TestCase;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\MariaDbConnection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\SQLiteConnection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Schema;
use Livewire\Livewire;
use PDO;
use ReflectionMethod;
use Workbench\App\Models\User;

/**
 * Who changed a finding, with integer, UUID and ULID user keys. The whole suite also runs with UUID user keys
 * (FILAMENT_SECURITY_SCANNER_TEST_USER_KEY=uuid).
 */
class UuidKeysTest extends TestCase
{
    use MakesFindings;

    private const string UUID = '0198f3a2-7c1e-7d3a-9b2e-5f4a6c8d1e02';

    private function columnType(): string
    {
        return strtolower(Schema::getColumnType('security_findings', 'status_by_id'));
    }

    private function upgrade(): void
    {
        (include __DIR__.'/../../database/migrations/2026_11_30_000003_change_status_by_id_to_the_user_key_type_in_security_findings.php')->up();
        ActorKey::forget();
    }

    public function test_the_column_follows_the_user_model(): void
    {
        $integer = in_array($this->columnType(), ['integer', 'int', 'bigint', 'int8'], true);

        $this->assertSame(!User::usesUuidKeys(), $integer);
        $this->assertSame(!User::usesUuidKeys(), ActorKey::integerColumn());
    }

    public function test_the_triage_action_signs_with_the_user_key(): void
    {
        Gate::define('security-scanner.view', static fn (): bool => true);
        Gate::define('security-scanner.triage', static fn (): bool => true);
        $finding = $this->makeFinding();

        Livewire::test(ListSecurityFindings::class)->callTableAction('acknowledge', $finding)->assertHasNoTableActionErrors();

        $this->assertSame((string) auth()->id(), (string) $finding->fresh()?->status_by_id);
        $this->assertNotNull($finding->fresh()?->status_by_id);
    }

    public function test_the_scan_job_is_dispatched_with_the_user_key(): void
    {
        $root = sys_get_temp_dir().'/ss-job-'.bin2hex(random_bytes(4));
        File::ensureDirectoryExists($root);
        $this->app->setBasePath($root);
        config(['security-scanner.enabled' => true, 'security-scanner.zones' => []]);

        try {
            // As the README tells hosts to: auth()->id(), a UUID with UUID users.
            SecurityScanJob::dispatchSync(auth()->id());
            // A UUID key with integer users too: no TypeError, and nobody is found to notify.
            SecurityScanJob::dispatchSync(self::UUID);
        } finally {
            File::deleteDirectory($root);
        }

        /** @var User $user */
        $user = auth()->user();
        $this->assertSame(1, $user->notifications()->count());
    }

    public function test_a_string_key_never_reaches_an_integer_column(): void
    {
        $this->assertSame(42, ActorKey::of('42'));
        $this->assertSame(42, ActorKey::of(42));
        $this->assertSame(0, ActorKey::of('0'));
        $this->assertSame(PHP_INT_MAX, ActorKey::of((string) PHP_INT_MAX));
        $this->assertSame(1234567890123456789, ActorKey::of('1234567890123456789'));

        // Not canonical integers: as strings for a string column, never for an integer one.
        foreach (['000123', '9223372036854775808', '-1', '+1', '1e3'] as $id) {
            $this->assertSame(User::usesUuidKeys() ? $id : null, ActorKey::of($id), $id);
        }
        $this->assertNull(ActorKey::of(null));
        $this->assertNull(ActorKey::of(''));
        $this->assertNull(ActorKey::of(str_repeat('a', 65)));
        $this->assertSame(User::usesUuidKeys() ? self::UUID : null, ActorKey::of(self::UUID));
    }

    public function test_the_upgrade_leaves_an_integer_column_alone_for_integer_users(): void
    {
        if (User::usesUuidKeys()) {
            $this->assertFalse(ActorKey::integerColumn());

            $this->upgrade(); // already typed after the user model: nothing to do

            $this->assertFalse(ActorKey::integerColumn());

            return;
        }

        config()->set('auth.providers.users.model', KeyIntUser::class);
        $this->upgrade();

        $this->assertTrue(ActorKey::integerColumn());
    }

    public function test_the_upgrade_retypes_an_integer_column_for_uuid_and_ulid_users(): void
    {
        if (User::usesUuidKeys()) {
            $this->assertFalse(ActorKey::integerColumn());

            return;
        }

        $finding = $this->makeFinding();
        config()->set('auth.providers.users.model', KeyUuidUser::class);
        $this->upgrade();

        $this->assertFalse(ActorKey::integerColumn());
        $finding->forceFill(['status_by_id' => self::UUID])->save();
        $this->assertSame(self::UUID, $finding->fresh()?->status_by_id);
        $this->assertSame(self::UUID, ActorKey::of(self::UUID));
    }

    public function test_the_upgrade_retypes_a_column_holding_integers_for_uuid_users(): void
    {
        if (User::usesUuidKeys()) {
            $this->assertFalse(ActorKey::integerColumn());

            return;
        }

        // Integers a 1.1 install may hold (0 included); on MariaDB and PostgreSQL they are cleared on the way to uuid.
        $zero = $this->makeFinding('storage/app/public/uploads/zero.php');
        $seven = $this->makeFinding('storage/app/public/uploads/seven.php');
        DB::table('security_findings')->where('id', $zero->getKey())->update(['status_by_id' => 0]);
        DB::table('security_findings')->where('id', $seven->getKey())->update(['status_by_id' => 7]);
        config()->set('auth.providers.users.model', KeyUuidUser::class);
        $this->upgrade();
        $this->upgrade();

        $this->assertFalse(ActorKey::integerColumn());
        $this->assertSame(2, DB::table('security_findings')->whereIn('id', [$zero->getKey(), $seven->getKey()])->count());
        $zero->forceFill(['status_by_id' => self::UUID])->save();
        $this->assertSame(self::UUID, $zero->fresh()?->status_by_id);
    }

    public function test_the_upgrade_recognises_mariadb_by_driver_and_by_server_version(): void
    {
        $migration = include __DIR__.'/../../database/migrations/2026_11_30_000003_change_status_by_id_to_the_user_key_type_in_security_findings.php';
        $isMaria = new ReflectionMethod($migration, 'isMaria');
        $server = function (string $version): PDO {
            $pdo = $this->createStub(PDO::class);
            $pdo->method('getAttribute')->willReturn($version);

            return $pdo;
        };

        $this->assertTrue($isMaria->invoke($migration, new MariaDbConnection($server('11.4.13-MariaDB'))));
        $this->assertTrue($isMaria->invoke($migration, new MySqlConnection($server('5.5.5-11.4.13-MariaDB-ubu2404'))));
        $this->assertFalse($isMaria->invoke($migration, new MySqlConnection($server('8.4.7'))));
        $this->assertFalse($isMaria->invoke($migration, new SQLiteConnection($server('3.46.1'))));
    }

    public function test_the_upgrade_types_plain_string_users_as_strings(): void
    {
        if (User::usesUuidKeys()) {
            $this->assertFalse(ActorKey::integerColumn());

            return;
        }

        $finding = $this->makeFinding();
        config()->set('auth.providers.users.model', KeyStringUser::class);
        $this->upgrade();

        $this->assertFalse(ActorKey::integerColumn());
        $this->assertContains($this->columnType(), ['varchar', 'string', 'character varying']);
        $finding->forceFill(['status_by_id' => 'admin@example.test'])->save();
        $this->assertSame('admin@example.test', $finding->fresh()?->status_by_id);
    }

    public function test_the_upgrade_types_ulid_users_as_ulids(): void
    {
        if (User::usesUuidKeys()) {
            $this->assertFalse(ActorKey::integerColumn());

            return;
        }

        config()->set('auth.providers.users.model', KeyUlidUser::class);
        $this->upgrade();

        $this->assertFalse(ActorKey::integerColumn());
    }
}

class KeyIntUser extends Model {}

class KeyStringUser extends Model
{
    protected $keyType = 'string';

    public $incrementing = false;
}

class KeyUuidUser extends Model
{
    use HasUuids;
}

class KeyUlidUser extends Model
{
    use HasUlids;
}
