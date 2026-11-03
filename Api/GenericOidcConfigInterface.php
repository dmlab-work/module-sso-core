<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Api;

/**
 * Raw stored settings of the generic OIDC preset, read in the consumer's scope
 * (current store for the storefront). Values are unparsed; `null` means unset
 * (Magento saves a cleared field as NULL).
 */
interface GenericOidcConfigInterface
{
    /**
     * Issuer URL or full discovery URL.
     */
    public function getIssuerUrl(): ?string;

    /**
     * Provider name shown on the login button.
     */
    public function getDisplayName(): ?string;

    /**
     * Requested scopes, whitespace or comma separated.
     */
    public function getScopes(): ?string;

    /**
     * Groups claim name; `null` or `''` means no group mapping.
     */
    public function getGroupsClaim(): ?string;

    /**
     * Extra authorization request parameters, one `key=value` per line.
     */
    public function getExtraAuthParams(): ?string;
}
