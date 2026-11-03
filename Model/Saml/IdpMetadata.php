<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

/**
 * Immutable SAML IdP metadata: entity ID, HTTP-Redirect SSO endpoint and signing certificates.
 */
class IdpMetadata
{
    /**
     * @param string $entityId
     * @param string $ssoUrl HTTP-Redirect binding SingleSignOnService location
     * @param string[] $signingCertificates base64 DER without PEM armour, at least one
     * @param string[] $nameIdFormats
     * @throws \InvalidArgumentException
     */
    public function __construct(
        private readonly string $entityId,
        private readonly string $ssoUrl,
        private readonly array $signingCertificates,
        private readonly array $nameIdFormats = []
    ) {
        if ($entityId === '' || $ssoUrl === '') {
            throw new \InvalidArgumentException('SAML IdP entity ID and SSO URL must not be empty.');
        }
        if ($signingCertificates === []) {
            throw new \InvalidArgumentException('SAML IdP metadata needs at least one signing certificate.');
        }
    }

    /**
     * Get the IdP entity ID (the expected assertion issuer).
     */
    public function getEntityId(): string
    {
        return $this->entityId;
    }

    /**
     * Get the HTTP-Redirect SingleSignOnService URL.
     */
    public function getSsoUrl(): string
    {
        return $this->ssoUrl;
    }

    /**
     * Get the signing certificates (base64 DER, no PEM armour).
     *
     * @return string[]
     */
    public function getSigningCertificates(): array
    {
        return array_values($this->signingCertificates);
    }

    /**
     * Get the NameID formats the IdP advertises.
     *
     * @return string[]
     */
    public function getNameIdFormats(): array
    {
        return array_values($this->nameIdFormats);
    }
}
