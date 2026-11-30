<?php

declare(strict_types=1);

namespace Asignua\FilamentSecurityScanner\Tests\Feature;

use Asignua\FilamentSecurityScanner\Filament\Resources\Security\Pages\ListSecurityFindings;
use Asignua\FilamentSecurityScanner\Support\ActorKey;
use Asignua\FilamentSecurityScanner\Tests\Concerns\MakesFindings;
use Asignua\FilamentSecurityScanner\Tests\TestCase;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Schema;
use Livewire\Livewire;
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

    public function test_a_string_key_never_reaches_an_integer_column(): void
    {
        $this->assertSame(42, ActorKey::of('42'));
        $this->assertSame(42, ActorKey::of(42));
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

class KeyUuidUser extends Model
{
    use HasUuids;
}

class KeyUlidUser extends Model
{
    use HasUlids;
}
