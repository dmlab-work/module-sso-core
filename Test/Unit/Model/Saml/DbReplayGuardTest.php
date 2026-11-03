<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Exception\SamlReplayException;
use DmLab\SsoCore\Exception\SamlResponseException;
use DmLab\SsoCore\Model\Saml\DbReplayGuard;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Adapter\DuplicateException;
use PHPUnit\Framework\TestCase;

class DbReplayGuardTest extends TestCase
{
    private const NOW = 1_800_000_000;
    private const ISSUER = 'https://idp.example.com/realms/magento';
    private const TABLE = 'm2_dmlab_ssocore_saml_assertion';

    private function guard(AdapterInterface $connection): DbReplayGuard
    {
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($connection);
        $resource->method('getTableName')->willReturnMap([[DbReplayGuard::TABLE, 'default', self::TABLE]]);

        return new DbReplayGuard($resource, self::NOW);
    }

    public function testFirstUseInsertsHashAndExpiry(): void
    {
        $connection = $this->createMock(AdapterInterface::class);
        $connection->expects(self::once())->method('insert')->with(
            self::TABLE,
            [
                'assertion_hash' => hash('sha256', self::ISSUER . "\n" . '_a1'),
                'expires_at' => self::NOW + 780,
            ]
        );

        $this->guard($connection)->assertFirstUse(self::ISSUER, '_a1', self::NOW + 780);
    }

    public function testDuplicateIsReplay(): void
    {
        $connection = $this->createStub(AdapterInterface::class);
        $connection->method('insert')->willThrowException(new DuplicateException('Duplicate entry'));

        try {
            $this->guard($connection)->assertFirstUse(self::ISSUER, '_a1', self::NOW + 780);
            self::fail('Expected SamlReplayException');
        } catch (SamlReplayException $e) {
            self::assertInstanceOf(SamlResponseException::class, $e);
            self::assertSame('replayed', $e->getReason());
            self::assertInstanceOf(DuplicateException::class, $e->getPrevious());
        }
    }

    public function testExpiredRowsPrunedBeforeInsert(): void
    {
        $calls = [];
        $connection = $this->createMock(AdapterInterface::class);
        $connection->expects(self::once())->method('delete')
            ->with(self::TABLE, ['expires_at < ?' => self::NOW])
            ->willReturnCallback(static function () use (&$calls): int {
                $calls[] = 'delete';
                return 0;
            });
        $connection->expects(self::once())->method('insert')
            ->willReturnCallback(static function () use (&$calls): int {
                $calls[] = 'insert';
                return 1;
            });

        $this->guard($connection)->assertFirstUse(self::ISSUER, '_a1', self::NOW + 780);

        self::assertSame(['delete', 'insert'], $calls);
    }

    public function testHashDiffersPerIssuer(): void
    {
        $hashes = [];
        $connection = $this->createMock(AdapterInterface::class);
        $connection->expects(self::exactly(2))->method('insert')
            ->willReturnCallback(static function (string $table, array $row) use (&$hashes): int {
                $hashes[] = $row['assertion_hash'];
                return 1;
            });
        $guard = $this->guard($connection);

        $guard->assertFirstUse('https://idp-a.example.com', '_a1', self::NOW + 780);
        $guard->assertFirstUse('https://idp-b.example.com', '_a1', self::NOW + 780);

        self::assertCount(2, array_unique($hashes));
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $hashes[0]);
    }
}
