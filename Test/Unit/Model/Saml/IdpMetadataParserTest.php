<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Exception\SamlMetadataException;
use DmLab\SsoCore\Model\Saml\IdpMetadataParser;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\KeyMaterial;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class IdpMetadataParserTest extends TestCase
{
    /**
     * Load a metadata fixture with certificate placeholders filled in.
     */
    public static function fixture(string $name): string
    {
        return strtr((string)file_get_contents(__DIR__ . '/_files/' . $name), [
            '%SIGNING_CERT%' => KeyMaterial::certificateBase64(KeyMaterial::IDP),
            '%SIGNING_CERT_2%' => KeyMaterial::certificateBase64(KeyMaterial::IDP_ROLLOVER),
            '%ENCRYPTION_CERT%' => KeyMaterial::certificateBase64(KeyMaterial::SP),
        ]);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function providerFixtures(): array
    {
        return [
            'keycloak' => [
                'keycloak.xml',
                'https://keycloak.example.com/realms/magento',
                'https://keycloak.example.com/realms/magento/protocol/saml',
            ],
            'entra' => [
                'entra.xml',
                'https://sts.windows.net/3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c/',
                'https://login.microsoftonline.com/3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c/saml2',
            ],
            'adfs' => [
                'adfs.xml',
                'http://adfs.example.com/adfs/services/trust',
                'https://adfs.example.com/adfs/ls/',
            ],
        ];
    }

    #[DataProvider('providerFixtures')]
    public function testParsesProviderMetadata(string $file, string $entityId, string $ssoUrl): void
    {
        $metadata = (new IdpMetadataParser())->parse(self::fixture($file));

        self::assertSame($entityId, $metadata->getEntityId());
        self::assertSame($ssoUrl, $metadata->getSsoUrl());
        self::assertSame([KeyMaterial::certificateBase64(KeyMaterial::IDP)], $metadata->getSigningCertificates());
    }

    public function testAdfsEncryptionCertIsNotASigningCert(): void
    {
        $metadata = (new IdpMetadataParser())->parse(self::fixture('adfs.xml'));

        self::assertNotContains(KeyMaterial::certificateBase64(KeyMaterial::SP), $metadata->getSigningCertificates());
    }

    public function testReadsAllNameIdFormats(): void
    {
        $metadata = (new IdpMetadataParser())->parse(self::fixture('keycloak.xml'));

        self::assertSame([
            'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
            'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
            'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
            'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
        ], $metadata->getNameIdFormats());
    }

    public function testTwoSigningCertificates(): void
    {
        $metadata = (new IdpMetadataParser())->parse(self::fixture('two-signing-certs.xml'));

        self::assertSame([
            KeyMaterial::certificateBase64(KeyMaterial::IDP),
            KeyMaterial::certificateBase64(KeyMaterial::IDP_ROLLOVER),
        ], $metadata->getSigningCertificates());
    }

    public function testCertificateWithoutUseIsSigning(): void
    {
        $xml = str_replace(' use="signing"', '', self::fixture('two-signing-certs.xml'));

        $metadata = (new IdpMetadataParser())->parse($xml);

        self::assertCount(2, $metadata->getSigningCertificates());
    }

    public function testExplicitEntityIdPicksEntity(): void
    {
        $metadata = (new IdpMetadataParser())->parse(
            self::fixture('two-entities.xml'),
            'https://idp-two.example.com/saml'
        );

        self::assertSame('https://idp-two.example.com/saml', $metadata->getEntityId());
        self::assertSame('https://idp-two.example.com/saml/sso', $metadata->getSsoUrl());
        self::assertSame(
            [KeyMaterial::certificateBase64(KeyMaterial::IDP_ROLLOVER)],
            $metadata->getSigningCertificates()
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function invalidMetadata(): array
    {
        $sp = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp">'
            . '<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>'
            . '</md:EntityDescriptor>';

        return [
            'empty' => ['', 'empty'],
            'not xml' => ['<md:EntityDescriptor', 'not valid XML'],
            'doctype' => [self::fixture('doctype.xml'), 'DOCTYPE'],
            'no idp descriptor' => [$sp, 'no IDPSSODescriptor'],
            'two entities' => [self::fixture('two-entities.xml'), 'specify the entity ID'],
            'post only' => [self::fixture('post-only.xml'), 'HTTP-POST, which is not supported'],
            'http sso url' => [
                str_replace('Location="https://', 'Location="http://', self::fixture('keycloak.xml')),
                'must use HTTPS',
            ],
            'no signing cert' => [self::fixture('no-signing-cert.xml'), 'no signing certificate'],
            'unreadable cert' => [
                str_replace(KeyMaterial::certificateBase64(KeyMaterial::IDP), 'QUJD', self::fixture('keycloak.xml')),
                'unreadable signing certificate',
            ],
            'empty entity id' => [
                str_replace(
                    'entityID="https://keycloak.example.com/realms/magento"',
                    'entityID=""',
                    self::fixture('keycloak.xml')
                ),
                'without entityID',
            ],
            'quote in entity id' => [
                str_replace(
                    'entityID="https://keycloak.example.com/realms/magento"',
                    'entityID="https://keycloak.example.com/&quot;x"',
                    self::fixture('keycloak.xml')
                ),
                'double quote',
            ],
        ];
    }

    #[DataProvider('invalidMetadata')]
    public function testRejectsInvalidMetadata(string $xml, string $message): void
    {
        $this->expectException(SamlMetadataException::class);
        $this->expectExceptionMessage($message);

        (new IdpMetadataParser())->parse($xml);
    }

    public function testUnknownEntityIdRejected(): void
    {
        $this->expectException(SamlMetadataException::class);
        $this->expectExceptionMessage('no IdP entity "https://other.example.com"');

        (new IdpMetadataParser())->parse(self::fixture('two-entities.xml'), 'https://other.example.com');
    }

    public function testNoLibxmlErrorsLeak(): void
    {
        try {
            (new IdpMetadataParser())->parse('<broken');
        } catch (SamlMetadataException) {
        }

        self::assertSame([], libxml_get_errors());
    }
}
