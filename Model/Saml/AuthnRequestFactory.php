<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use OneLogin\Saml2\Auth;

/**
 * Builds an SP-initiated AuthnRequest over HTTP-Redirect (signed per SpConfig).
 */
class AuthnRequestFactory
{
    /**
     * 32 random bytes → 43-char base64url RelayState.
     */
    private const RANDOM_BYTES = 32;

    /**
     * @param SettingsFactory $settingsFactory
     */
    public function __construct(
        private readonly SettingsFactory $settingsFactory
    ) {
    }

    /**
     * Build the AuthnRequest redirect URL and its one-time state.
     *
     * @param SpConfig $sp
     * @param IdpMetadata $idp
     * @throws \OneLogin\Saml2\Error
     */
    public function create(SpConfig $sp, IdpMetadata $idp): AuthnRequest
    {
        $relayState = rtrim(strtr(base64_encode(random_bytes(self::RANDOM_BYTES)), '+/', '-_'), '=');
        $auth = new Auth($this->settingsFactory->toArray($sp, $idp));
        $url = (string)$auth->login($relayState, [], false, false, true);

        return new AuthnRequest($url, $relayState, (string)$auth->getLastRequestID(), $idp->getEntityId());
    }
}
