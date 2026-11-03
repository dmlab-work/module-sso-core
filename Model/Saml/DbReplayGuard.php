<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use DmLab\SsoCore\Api\SamlReplayGuardInterface;
use DmLab\SsoCore\Exception\SamlReplayException;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\DuplicateException;

/**
 * Replay guard on a primary-keyed table: the INSERT is the atomic first-use check.
 */
class DbReplayGuard implements SamlReplayGuardInterface
{
    public const TABLE = 'dmlab_ssocore_saml_assertion';

    /**
     * @param ResourceConnection $resource
     * @param int|null $now fixed clock for tests
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly ?int $now = null
    ) {
    }

    /**
     * @inheritDoc
     */
    public function assertFirstUse(string $issuer, string $assertionId, int $expiresAt): void
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);

        $connection->delete($table, ['expires_at < ?' => $this->now ?? time()]);

        try {
            $connection->insert($table, [
                'assertion_hash' => $this->hash($issuer, $assertionId),
                'expires_at' => $expiresAt,
            ]);
        } catch (DuplicateException $e) {
            throw new SamlReplayException('SAML assertion ' . $assertionId . ' was already used.', $e);
        }
    }

    /**
     * Row key for an issuer + assertion ID pair.
     *
     * @param string $issuer
     * @param string $assertionId
     * @return string
     */
    private function hash(string $issuer, string $assertionId): string
    {
        return hash('sha256', $issuer . "\n" . $assertionId);
    }
}
