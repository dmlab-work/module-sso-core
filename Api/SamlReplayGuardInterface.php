<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Api;

use DmLab\SsoCore\Exception\SamlReplayException;

/**
 * One-time use guard for SAML assertions; must be atomic across parallel requests.
 */
interface SamlReplayGuardInterface
{
    /**
     * Record the assertion as used, or reject it when the pair was seen before.
     *
     * @param string $issuer IdP entity ID
     * @param string $assertionId
     * @param int $expiresAt unix time after which the record may be pruned
     * @throws SamlReplayException
     */
    public function assertFirstUse(string $issuer, string $assertionId, int $expiresAt): void;
}
