<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use OneLogin\Saml2\Constants;

/**
 * Immutable SAML service provider configuration (product-owned values).
 */
class SpConfig
{
    /**
     * @param string $entityId
     * @param string $acsUrl HTTP-POST AssertionConsumerService URL
     * @param string $nameIdFormat
     * @param string|null $certificate PEM, required with the private key for signing or decryption
     * @param string|null $privateKey PEM, unencrypted
     * @param bool $signAuthnRequests
     * @param bool $requireEncryptedAssertions
     * @param bool $wantMessagesSigned require a signed Response envelope in addition to the signed assertion
     * @param bool $allowIdpInitiated accept unsolicited responses (login CSRF risk)
     * @throws \InvalidArgumentException
     */
    public function __construct(
        private readonly string $entityId,
        private readonly string $acsUrl,
        private readonly string $nameIdFormat = Constants::NAMEID_UNSPECIFIED,
        private readonly ?string $certificate = null,
        private readonly ?string $privateKey = null,
        private readonly bool $signAuthnRequests = false,
        private readonly bool $requireEncryptedAssertions = false,
        private readonly bool $wantMessagesSigned = false,
        private readonly bool $allowIdpInitiated = false
    ) {
        if (trim($entityId) === '') {
            throw new \InvalidArgumentException('SAML SP entity ID must not be empty.');
        }
        if (trim($nameIdFormat) === '') {
            throw new \InvalidArgumentException('SAML SP NameID format must not be empty.');
        }
        $this->assertAcsUrl($acsUrl);
        $this->assertKeyPair();
    }

    /**
     * Get the SP entity ID (the expected assertion audience).
     */
    public function getEntityId(): string
    {
        return $this->entityId;
    }

    /**
     * Get the AssertionConsumerService URL.
     */
    public function getAcsUrl(): string
    {
        return $this->acsUrl;
    }

    /**
     * Get the requested NameID format.
     */
    public function getNameIdFormat(): string
    {
        return $this->nameIdFormat;
    }

    /**
     * Get the SP certificate (PEM), if any.
     */
    public function getCertificate(): ?string
    {
        return $this->certificate;
    }

    /**
     * Get the SP private key (PEM), if any.
     */
    public function getPrivateKey(): ?string
    {
        return $this->privateKey;
    }

    /**
     * Whether AuthnRequests are signed.
     */
    public function signAuthnRequests(): bool
    {
        return $this->signAuthnRequests;
    }

    /**
     * Whether plaintext assertions are rejected.
     */
    public function requireEncryptedAssertions(): bool
    {
        return $this->requireEncryptedAssertions;
    }

    /**
     * Whether the Response envelope must be signed too.
     */
    public function wantMessagesSigned(): bool
    {
        return $this->wantMessagesSigned;
    }

    /**
     * Whether unsolicited (IdP-initiated) responses are accepted.
     */
    public function allowIdpInitiated(): bool
    {
        return $this->allowIdpInitiated;
    }

    /**
     * HTTPS (http only for localhost), with a host, no query or fragment, in the library's canonical form.
     *
     * @param string $url
     * @throws \InvalidArgumentException
     */
    private function assertAcsUrl(string $url): void
    {
        $parts = parse_url($url); // phpcs:ignore Magento2.Functions.DiscouragedFunction
        $scheme = is_array($parts) ? strtolower($parts['scheme'] ?? '') : '';
        $host = is_array($parts) ? strtolower($parts['host'] ?? '') : '';
        if ($host === '' || !($scheme === 'https' || ($scheme === 'http' && $host === 'localhost'))) {
            throw new \InvalidArgumentException(
                sprintf('SAML ACS URL must be an https URL (http only for localhost): "%s".', $url)
            );
        }
        if (isset($parts['query']) || isset($parts['fragment'])) {
            throw new \InvalidArgumentException(
                sprintf('SAML ACS URL must not have a query or fragment: "%s".', $url)
            );
        }
        // onelogin rebuilds the current URL with a lowercase scheme and no :80/:443, then prefix-matches Destination.
        if ($parts['scheme'] !== $scheme || in_array($parts['port'] ?? null, [80, 443], true)) {
            throw new \InvalidArgumentException(
                sprintf('SAML ACS URL must use a lowercase scheme and omit port 80/443: "%s".', $url)
            );
        }
    }

    /**
     * Certificate and key come together, are readable and match; required for signing or decryption.
     *
     * @throws \InvalidArgumentException
     */
    private function assertKeyPair(): void
    {
        $hasCert = $this->certificate !== null && trim($this->certificate) !== '';
        $hasKey = $this->privateKey !== null && trim($this->privateKey) !== '';
        if (($this->signAuthnRequests || $this->requireEncryptedAssertions) && !($hasCert && $hasKey)) {
            throw new \InvalidArgumentException(
                'SAML SP certificate and private key are required to sign AuthnRequests or decrypt assertions.'
            );
        }
        if (!$hasCert && !$hasKey) {
            return;
        }
        if ($hasCert !== $hasKey) {
            throw new \InvalidArgumentException('SAML SP certificate and private key must be set together.');
        }

        // phpcs:disable Generic.PHP.NoSilencedErrors
        $cert = @openssl_x509_read((string)$this->certificate);
        $key = @openssl_pkey_get_private((string)$this->privateKey);
        $matches = $cert !== false && $key !== false && @openssl_x509_check_private_key($cert, $key);
        // phpcs:enable Generic.PHP.NoSilencedErrors
        do {
            $opensslError = openssl_error_string(); // drain the queue so it cannot leak into later calls
        } while ($opensslError !== false);

        if ($cert === false) {
            throw new \InvalidArgumentException('SAML SP certificate is not a readable PEM certificate.');
        }
        if ($key === false) {
            throw new \InvalidArgumentException('SAML SP private key is not a readable unencrypted PEM key.');
        }
        if (!$matches) {
            throw new \InvalidArgumentException('SAML SP private key does not match the certificate.');
        }
    }
}
