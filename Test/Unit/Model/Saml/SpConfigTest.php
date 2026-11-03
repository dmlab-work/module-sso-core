<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Model\Saml\SpConfig;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\KeyMaterial;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class SpConfigTest extends TestCase
{
    private const ENTITY_ID = 'https://magento.example.com/sso/saml/metadata';
    private const ACS = 'https://magento.example.com/sso/saml/acs';

    public function testDefaults(): void
    {
        $config = new SpConfig(self::ENTITY_ID, self::ACS);

        self::assertSame(self::ENTITY_ID, $config->getEntityId());
        self::assertSame(self::ACS, $config->getAcsUrl());
        self::assertSame('urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', $config->getNameIdFormat());
        self::assertNull($config->getCertificate());
        self::assertNull($config->getPrivateKey());
        self::assertFalse($config->signAuthnRequests());
        self::assertFalse($config->requireEncryptedAssertions());
        self::assertFalse($config->wantMessagesSigned());
        self::assertFalse($config->allowIdpInitiated());
    }

    public function testAllOptions(): void
    {
        $config = new SpConfig(
            self::ENTITY_ID,
            self::ACS,
            'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
            KeyMaterial::certificate(KeyMaterial::SP),
            KeyMaterial::privateKey(KeyMaterial::SP),
            signAuthnRequests: true,
            requireEncryptedAssertions: true,
            wantMessagesSigned: true,
            allowIdpInitiated: true
        );

        self::assertSame('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $config->getNameIdFormat());
        self::assertSame(KeyMaterial::certificate(KeyMaterial::SP), $config->getCertificate());
        self::assertSame(KeyMaterial::privateKey(KeyMaterial::SP), $config->getPrivateKey());
        self::assertTrue($config->signAuthnRequests());
        self::assertTrue($config->requireEncryptedAssertions());
        self::assertTrue($config->wantMessagesSigned());
        self::assertTrue($config->allowIdpInitiated());
    }

    public function testHttpLocalhostAcsAllowed(): void
    {
        self::assertSame(
            'http://localhost:8080/sso/saml/acs',
            (new SpConfig(self::ENTITY_ID, 'http://localhost:8080/sso/saml/acs'))->getAcsUrl()
        );
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function providerInvalid(): array
    {
        return [
            'empty entity ID' => [' ', self::ACS, 'entity ID'],
            'http ACS' => [self::ENTITY_ID, 'http://magento.example.com/acs', 'https'],
            'relative ACS' => [self::ENTITY_ID, '/sso/saml/acs', 'https'],
            'no host' => [self::ENTITY_ID, 'https:///acs', 'https'],
            'ftp ACS' => [self::ENTITY_ID, 'ftp://magento.example.com/acs', 'https'],
            'query' => [self::ENTITY_ID, self::ACS . '?store=1', 'query or fragment'],
            'fragment' => [self::ENTITY_ID, self::ACS . '#x', 'query or fragment'],
            'uppercase scheme' => [self::ENTITY_ID, 'HTTPS://magento.example.com/acs', 'lowercase scheme'],
            'explicit 443' => [self::ENTITY_ID, 'https://magento.example.com:443/acs', 'omit port 80/443'],
            'explicit 80' => [self::ENTITY_ID, 'http://localhost:80/acs', 'omit port 80/443'],
        ];
    }

    #[DataProvider('providerInvalid')]
    public function testRejectsInvalidValues(string $entityId, string $acsUrl, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new SpConfig($entityId, $acsUrl);
    }

    public function testRejectsEmptyNameIdFormat(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('NameID format');

        new SpConfig(self::ENTITY_ID, self::ACS, '');
    }

    /**
     * @return array<string, array{bool, bool}>
     */
    public static function providerKeyRequired(): array
    {
        return ['sign requests' => [true, false], 'require encryption' => [false, true]];
    }

    #[DataProvider('providerKeyRequired')]
    public function testKeyPairRequiredForSigningOrDecryption(bool $sign, bool $encrypt): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('required');

        new SpConfig(
            self::ENTITY_ID,
            self::ACS,
            certificate: KeyMaterial::certificate(KeyMaterial::SP),
            signAuthnRequests: $sign,
            requireEncryptedAssertions: $encrypt
        );
    }

    public function testCertificateWithoutKeyRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('set together');

        new SpConfig(self::ENTITY_ID, self::ACS, certificate: KeyMaterial::certificate(KeyMaterial::SP));
    }

    public function testMismatchedKeyRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('does not match');

        new SpConfig(
            self::ENTITY_ID,
            self::ACS,
            certificate: KeyMaterial::certificate(KeyMaterial::SP),
            privateKey: KeyMaterial::privateKey(KeyMaterial::ATTACKER),
            signAuthnRequests: true
        );
    }

    public function testUnreadableCertificateRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('readable PEM certificate');

        new SpConfig(
            self::ENTITY_ID,
            self::ACS,
            certificate: 'not a cert',
            privateKey: KeyMaterial::privateKey(KeyMaterial::SP)
        );
    }

    public function testUnreadableKeyRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('readable unencrypted PEM key');

        new SpConfig(
            self::ENTITY_ID,
            self::ACS,
            certificate: KeyMaterial::certificate(KeyMaterial::SP),
            privateKey: 'not a key'
        );
    }

    public function testValidationLeavesNoOpensslErrors(): void
    {
        try {
            new SpConfig(self::ENTITY_ID, self::ACS, certificate: 'x', privateKey: 'y');
        } catch (\InvalidArgumentException) {
            // expected
        }

        self::assertFalse(openssl_error_string());
    }
}
