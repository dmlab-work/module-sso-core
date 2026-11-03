<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use DmLab\SsoCore\Exception\SamlMetadataException;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\IdPMetadataParser as LibraryParser;
use OneLogin\Saml2\Utils;

/**
 * Parses SAML IdP metadata XML (pasted or fetched) into {@see IdpMetadata}.
 */
class IdpMetadataParser
{
    private const IDP_ENTITIES = '//md:EntityDescriptor[md:IDPSSODescriptor]';

    /**
     * Same selection as the library; `use` omitted means signing + encryption.
     */
    private const SIGNING_CERTS = './md:KeyDescriptor[not(contains(@use, "encryption"))]'
        . '/ds:KeyInfo/ds:X509Data/ds:X509Certificate';

    /**
     * Parse metadata; `$entityId` selects the IdP when the document holds more than one.
     *
     * @param string $xml
     * @param string|null $entityId
     * @throws SamlMetadataException
     */
    public function parse(string $xml, ?string $entityId = null): IdpMetadata
    {
        $dom = $this->load($xml);
        $entity = $this->selectEntity($dom, $entityId);
        /** @var \DOMElement $descriptor */
        $descriptor = Utils::query($dom, './md:IDPSSODescriptor', $entity)->item(0);
        $entityId = $entity->getAttribute('entityID');
        if ($entityId === '') {
            throw new SamlMetadataException('SAML IdP metadata has an EntityDescriptor without entityID.');
        }
        if (str_contains($entityId, '"')) {
            // The library interpolates the entity ID into an XPath string literal.
            throw new SamlMetadataException('SAML IdP entity ID must not contain a double quote.');
        }

        try {
            $info = LibraryParser::parseXML($xml, $entityId, null, Constants::BINDING_HTTP_REDIRECT);
        } catch (\Exception $e) {
            throw new SamlMetadataException('SAML IdP metadata cannot be parsed: ' . $e->getMessage(), 0, $e);
        }
        $idp = $info['idp'] ?? [];

        $sso = $idp['singleSignOnService'] ?? [];
        if (($sso['binding'] ?? '') !== Constants::BINDING_HTTP_REDIRECT) {
            throw new SamlMetadataException(sprintf(
                'SAML IdP "%s" has no HTTP-Redirect SingleSignOnService%s.',
                $entityId,
                isset($sso['binding']) ? ' (only ' . $sso['binding'] . ', which is not supported)' : ''
            ));
        }
        $ssoUrl = (string)($sso['url'] ?? '');
        if (!$this->isHttps($ssoUrl)) {
            throw new SamlMetadataException(sprintf('SAML IdP SSO URL must use HTTPS: "%s".', $ssoUrl));
        }

        return new IdpMetadata(
            $entityId,
            $ssoUrl,
            $this->signingCertificates($dom, $descriptor, $idp, $entityId),
            $this->nameIdFormats($descriptor)
        );
    }

    /**
     * Load the XML with DOCTYPE/ENTITY blocked and libxml warnings captured.
     *
     * @param string $xml
     * @throws SamlMetadataException
     */
    private function load(string $xml): \DOMDocument
    {
        if (trim($xml) === '') {
            throw new SamlMetadataException('SAML IdP metadata is empty.');
        }

        $previous = libxml_use_internal_errors(true);
        try {
            $dom = Utils::loadXML(new \DOMDocument(), $xml);
        } catch (\Exception $e) {
            throw new SamlMetadataException('SAML IdP metadata rejected: ' . $e->getMessage(), 0, $e);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
        if (!$dom instanceof \DOMDocument) {
            throw new SamlMetadataException('SAML IdP metadata is not valid XML.');
        }

        return $dom;
    }

    /**
     * Pick the single IdP EntityDescriptor (or the one for `$entityId`).
     *
     * @param \DOMDocument $dom
     * @param string|null $entityId
     * @throws SamlMetadataException
     */
    private function selectEntity(\DOMDocument $dom, ?string $entityId): \DOMElement
    {
        $entities = [];
        foreach (Utils::query($dom, self::IDP_ENTITIES) as $entity) {
            if ($entity instanceof \DOMElement) {
                $entities[$entity->getAttribute('entityID')] = $entity;
            }
        }

        if ($entities === []) {
            throw new SamlMetadataException('SAML metadata has no IDPSSODescriptor.');
        }
        if ($entityId === null || $entityId === '') {
            if (count($entities) > 1) {
                throw new SamlMetadataException(sprintf(
                    'SAML metadata holds %d IdP entities; specify the entity ID (one of: %s).',
                    count($entities),
                    implode(', ', array_keys($entities))
                ));
            }
            return reset($entities);
        }
        if (!isset($entities[$entityId])) {
            throw new SamlMetadataException(sprintf('SAML metadata has no IdP entity "%s".', $entityId));
        }

        return $entities[$entityId];
    }

    /**
     * Signing certificates from the library result, gated on a signing-capable KeyDescriptor.
     *
     * The library collapses a lone encryption certificate into `x509cert`, so its output alone
     * cannot tell signing from encryption-only metadata.
     *
     * @param \DOMDocument $dom
     * @param \DOMElement $descriptor
     * @param array<string,mixed> $idp
     * @param string $entityId
     * @return string[]
     * @throws SamlMetadataException
     */
    private function signingCertificates(
        \DOMDocument $dom,
        \DOMElement $descriptor,
        array $idp,
        string $entityId
    ): array {
        $certs = Utils::query($dom, self::SIGNING_CERTS, $descriptor)->length > 0
            ? ($idp['x509certMulti']['signing'] ?? [$idp['x509cert'] ?? ''])
            : [];

        $certs = array_values(array_unique(array_filter(
            array_map(static fn($cert) => (string)preg_replace('/\s+/', '', (string)$cert), (array)$certs),
            static fn(string $cert) => $cert !== ''
        )));
        if ($certs === []) {
            throw new SamlMetadataException(sprintf('SAML IdP "%s" has no signing certificate.', $entityId));
        }
        foreach ($certs as $cert) {
            $pem = Utils::formatCert($cert);
            $readable = @openssl_x509_read($pem) !== false; // phpcs:ignore Generic.PHP.NoSilencedErrors
            do {
                $opensslError = openssl_error_string(); // drain the queue so it cannot leak into later calls
            } while ($opensslError !== false);
            if (!$readable) {
                throw new SamlMetadataException(
                    sprintf('SAML IdP "%s" has an unreadable signing certificate.', $entityId)
                );
            }
        }

        return $certs;
    }

    /**
     * All advertised NameID formats (the library returns only the first).
     *
     * @param \DOMElement $descriptor
     * @return string[]
     */
    private function nameIdFormats(\DOMElement $descriptor): array
    {
        $formats = [];
        foreach ($descriptor->childNodes as $node) {
            if ($node instanceof \DOMElement
                && $node->namespaceURI === Constants::NS_MD
                && $node->localName === 'NameIDFormat'
            ) {
                $value = trim($node->textContent);
                if ($value !== '') {
                    $formats[] = $value;
                }
            }
        }

        return array_values(array_unique($formats));
    }

    /**
     * Whether the URL is https with a host.
     *
     * @param string $url
     */
    private function isHttps(string $url): bool
    {
        $parts = parse_url($url); // phpcs:ignore Magento2.Functions.DiscouragedFunction

        return is_array($parts)
            && strtolower($parts['scheme'] ?? '') === 'https'
            && ($parts['host'] ?? '') !== '';
    }
}
