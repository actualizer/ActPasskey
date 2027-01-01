<?php declare(strict_types=1);

namespace Actualize\Passkey\Tests\Integration;

use Actualize\Passkey\ActPasskey;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Migration\MigrationStep;
use Shopware\Core\Framework\Plugin\Context\UninstallContext;
use Shopware\Core\Framework\Test\TestCaseBase\KernelTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * DDL commits implicitly, so this test deliberately runs without the transaction
 * wrapper of IntegrationTestBehaviour and restores the schema itself.
 *
 * @internal
 */
final class PluginUninstallTest extends TestCase
{
    use KernelTestBehaviour;

    private const TABLES = ['act_passkey_credential', 'act_passkey_user_handle'];

    protected function tearDown(): void
    {
        $this->runAllMigrations();
        $this->connection()->executeStatement(
            'DELETE FROM `act_passkey_user_handle` WHERE `account_id` = \'uninstall-test\''
        );
    }

    public function testUninstallRemovesAllTablesAndTheMigrationsRecreateThem(): void
    {
        $this->uninstall(keepUserData: false);
        self::assertSame([], $this->existingTables());

        $this->runAllMigrations();
        self::assertSame(self::TABLES, $this->existingTables());
    }

    public function testUninstallKeepsTheDataWhenAsked(): void
    {
        $this->insertHandle();

        $this->uninstall(keepUserData: true);

        self::assertSame(self::TABLES, $this->existingTables());
        self::assertSame(1, $this->handleCount());
    }

    /**
     * Up to 1.4.1 an uninstall dropped the migration records but left the tables behind.
     */
    public function testAllMigrationsRunAgainOnExistingTables(): void
    {
        $before = $this->columns();

        $this->runAllMigrations();

        self::assertSame($before, $this->columns());
    }

    public function testRerunningTheRelyingPartyMigrationLeavesUnboundCredentialsAlone(): void
    {
        $connection = $this->connection();
        $id = Uuid::randomBytes();
        $connection->insert('act_passkey_credential', [
            'id' => $id,
            'realm' => 'customer',
            'credential_id' => random_bytes(32),
            'public_key' => 'key',
            'sign_count' => 0,
            'user_handle' => random_bytes(32),
            'created_at' => '2026-01-01 00:00:00.000',
        ]);

        try {
            $this->runAllMigrations();

            self::assertNull($connection->fetchOne(
                'SELECT `rp_id` FROM `act_passkey_credential` WHERE `id` = :id',
                ['id' => $id]
            ));
        } finally {
            $connection->delete('act_passkey_credential', ['id' => $id]);
        }
    }

    private function uninstall(bool $keepUserData): void
    {
        $plugin = $this->getContainer()->get('kernel')->getBundle('ActPasskey');
        self::assertInstanceOf(ActPasskey::class, $plugin);

        $context = $this->createStub(UninstallContext::class);
        $context->method('keepUserData')->willReturn($keepUserData);
        $context->method('getContext')->willReturn(Context::createCLIContext());

        $plugin->uninstall($context);
    }

    private function runAllMigrations(): void
    {
        $files = glob(__DIR__ . '/../../src/Migration/Migration*.php');
        self::assertNotEmpty($files);
        sort($files);

        foreach ($files as $file) {
            $class = 'Actualize\\Passkey\\Migration\\' . basename($file, '.php');
            $migration = new $class();
            self::assertInstanceOf(MigrationStep::class, $migration);
            $migration->update($this->connection());
        }
    }

    private function insertHandle(): void
    {
        // An admin-realm handle without an account would be removed by the orphan migration.
        $this->connection()->insert('act_passkey_user_handle', [
            'id' => Uuid::randomBytes(),
            'realm' => 'test',
            'account_id' => 'uninstall-test',
            'user_handle' => random_bytes(32),
            'created_at' => '2026-01-01 00:00:00.000',
        ]);
    }

    private function handleCount(): int
    {
        return (int) $this->connection()->fetchOne(
            'SELECT COUNT(*) FROM `act_passkey_user_handle` WHERE `account_id` = \'uninstall-test\''
        );
    }

    /**
     * @return list<mixed>
     */
    private function existingTables(): array
    {
        return $this->connection()->fetchFirstColumn(
            'SELECT `TABLE_NAME` FROM `information_schema`.`TABLES`
             WHERE `TABLE_SCHEMA` = DATABASE() AND `TABLE_NAME` LIKE \'act\_passkey\_%\'
             ORDER BY `TABLE_NAME`'
        );
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function columns(): array
    {
        return $this->connection()->fetchAllAssociative(
            'SELECT `TABLE_NAME`, `COLUMN_NAME`, `COLUMN_TYPE`, `IS_NULLABLE` FROM `information_schema`.`COLUMNS`
             WHERE `TABLE_SCHEMA` = DATABASE() AND `TABLE_NAME` LIKE \'act\_passkey\_%\'
             ORDER BY `TABLE_NAME`, `ORDINAL_POSITION`'
        );
    }

    private function connection(): Connection
    {
        $connection = $this->getContainer()->get(Connection::class);
        self::assertInstanceOf(Connection::class, $connection);

        return $connection;
    }
}
