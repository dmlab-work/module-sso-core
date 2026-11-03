<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Model\Saml\SettingsFactory;
use DmLab\SsoCore\Model\Saml\SpConfig;
use DmLab\SsoCore\Model\Saml\SpMetadataBuilder;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\KeyMaterial;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;

class SpMetadataBuilderTest extends TestCase
{
    private const ENTITY_ID = 'https://magento.example.com/sso/saml/metadata';
    private const ACS = 'https://magento.example.com/sso/saml/acs';

    public function testBasicMetadata(): void
    {
        $dom = $this->load($this->builder()->build(new SpConfig(self::ENTITY_ID, self::ACS)));

        self::assertSame(self::ENTITY_ID, $this->value($dom, '/md:EntityDescriptor/@entityID'));
        self::assertSame(self::ACS, $this->value($dom, '//md:SPSSODescriptor/md:AssertionConsumerService/@Location'));
        self::assertSame(
            Constants::BINDING_HTTP_POST,
            $this->value($dom, '//md:SPSSODescriptor/md:AssertionConsumerService/@Binding')
        );
        self::assertSame(Constants::NAMEID_UNSPECIFIED, $this->value($dom, '//md:SPSSODescriptor/md:NameIDFormat'));
        self::assertSame('true', $this->value($dom, '//md:SPSSODescriptor/@WantAssertionsSigned'));
        self::assertSame('false', $this->value($dom, '//md:SPSSODescriptor/@AuthnRequestsSigned'));
        self::assertSame(0, Utils::query($dom, '//md:KeyDescriptor')->length);
    }

    public function testCustomNameIdFormat(): void
    {
        $sp = new SpConfig(self::ENTITY_ID, self::ACS, Constants::NAMEID_PERSISTENT);

        $dom = $this->load($this->builder()->build($sp));

        self::assertSame(Constants::NAMEID_PERSISTENT, $this->value($dom, '//md:SPSSODescriptor/md:NameIDFormat'));
    }

    public function testKeyDescriptorsWhenCertificateSet(): void
    {
        $sp = new SpConfig(
            self::ENTITY_ID,
            self::ACS,
            certificate: KeyMaterial::certificate(KeyMaterial::SP),
            privateKey: KeyMaterial::privateKey(KeyMaterial::SP),
            signAuthnRequests: true
        );

        $dom = $this->load($this->builder()->build($sp));

        self::assertSame('true', $this->value($dom, '//md:SPSSODescriptor/@AuthnRequestsSigned'));
        foreach (['signing', 'encryption'] as $use) {
            self::assertSame(
                KeyMaterial::certificateBase64(KeyMaterial::SP),
                (string)preg_replace('/\s+/', '', $this->value(
                    $dom,
                    '//md:KeyDescriptor[@use="' . $use . '"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate'
                ))
            );
        }
        self::assertStringNotContainsString('PRIVATE KEY', $dom->saveXML());
    }

    public function testValidUntilPassedThrough(): void
    {
        $validUntil = time() + 86400;

        $dom = $this->load($this->builder()->build(new SpConfig(self::ENTITY_ID, self::ACS), $validUntil));

        self::assertSame(Utils::parseTime2SAML($validUntil), $this->value($dom, '/md:EntityDescriptor/@validUntil'));
    }

    public function testExpiredValidUntilRejected(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('expired_xml');

        $this->builder()->build(new SpConfig(self::ENTITY_ID, self::ACS), time() - 60);
    }

    public function testLibxmlErrorModeRestored(): void
    {
        $previous = libxml_use_internal_errors(false);
        try {
            $this->builder()->build(new SpConfig(self::ENTITY_ID, self::ACS));

            self::assertFalse(libxml_use_internal_errors());
        } finally {
            libxml_use_internal_errors($previous);
        }
    }

    private function builder(): SpMetadataBuilder
    {
        return new SpMetadataBuilder(new SettingsFactory());
    }

    private function load(string $xml): \DOMDocument
    {
        $dom = Utils::loadXML(new \DOMDocument(), $xml);
        self::assertInstanceOf(\DOMDocument::class, $dom);

        return $dom;
    }

    private function value(\DOMDocument $dom, string $query): string
    {
        $node = Utils::query($dom, $query)->item(0);
        self::assertNotNull($node, $query);

        return trim((string)$node->nodeValue);
    }
}
