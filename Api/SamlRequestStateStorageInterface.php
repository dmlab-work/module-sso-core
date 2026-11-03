<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Api;

use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;

/**
 * Storage contract for the SAML request state, keyed by RelayState.
 *
 * The core ships no implementation — persistence is a product concern. State must be bound to the
 * browser that started the login (session or a `SameSite=None; Secure` cookie), or login CSRF is possible.
 */
interface SamlRequestStateStorageInterface
{
    /**
     * Persist the request state ahead of the redirect to the IdP.
     *
     * @param SamlRequestStateInterface $state
     */
    public function save(SamlRequestStateInterface $state): void;

    /**
     * Load and invalidate the one-time state matching the posted RelayState.
     *
     * Returns null when unknown/expired; a second call for the same value must
     * return null (replay protection).
     *
     * @param string $relayState
     */
    public function consume(string $relayState): ?SamlRequestStateInterface;
}
