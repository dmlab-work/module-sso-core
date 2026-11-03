<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Api\Data;

/**
 * One-time SAML request state the consumer persists between the AuthnRequest redirect and the ACS POST.
 */
interface SamlRequestStateInterface
{
    /**
     * Opaque RelayState sent with the AuthnRequest and echoed back to the ACS.
     */
    public function getRelayState(): string;

    /**
     * AuthnRequest ID the response's InResponseTo must match.
     */
    public function getRequestId(): string;

    /**
     * Entity ID of the IdP the request was sent to.
     */
    public function getIdpEntityId(): string;
}
