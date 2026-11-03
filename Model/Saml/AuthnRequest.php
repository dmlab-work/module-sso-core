<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;

/**
 * Immutable SP-initiated AuthnRequest: the HTTP-Redirect URL plus the state the consumer persists.
 */
class AuthnRequest implements SamlRequestStateInterface
{
    /**
     * @param string $url
     * @param string $relayState
     * @param string $requestId
     * @param string $idpEntityId
     */
    public function __construct(
        private readonly string $url,
        private readonly string $relayState,
        private readonly string $requestId,
        private readonly string $idpEntityId
    ) {
    }

    /**
     * Absolute IdP SSO URL (SAMLRequest, RelayState and, when signed, SigAlg + Signature) to redirect to.
     */
    public function getUrl(): string
    {
        return $this->url;
    }

    /**
     * Get the RelayState.
     */
    public function getRelayState(): string
    {
        return $this->relayState;
    }

    /**
     * Get the AuthnRequest ID.
     */
    public function getRequestId(): string
    {
        return $this->requestId;
    }

    /**
     * Get the IdP entity ID.
     */
    public function getIdpEntityId(): string
    {
        return $this->idpEntityId;
    }
}
