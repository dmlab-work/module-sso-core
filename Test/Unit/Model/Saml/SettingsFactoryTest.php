<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Model\Saml\IdpMetadata;
use DmLab\SsoCore\Model\Saml\SettingsFactory;
use DmLab\SsoCore\Model\Saml\SpConfig;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\KeyMaterial;
use OneLogin\Saml2\Constants;
use PHPUnit\Framework\TestCase;

class SettingsFactoryTest extends TestCase
{
    private const SP_ENTITY = 'https://magento.example.com/sso/saml/metadata';
    private const ACS = 'https://magento.example.com/sso/saml/acs';
    private const IDP_ENTITY = 'https://keycloak.example.com/realms/magento';
    private const SSO = 'https://keycloak.example.com/realms/magento/protocol/saml';

    public function testSecurityFlagsDefaults(): void
    {
        $security = (new SettingsFactory())->create($this->sp(), $this->idp())->getSecurityData();

        self::assertTrue($security['wantAssertionsSigned']);
        self::assertFalse($security['wantMessagesSigned']);
        self::assertFalse($security['wantAssertionsEncrypted']);
        self::assertFalse($security['authnRequestsSigned']);
        self::assertTrue($security['wantNameId']);
        self::assertTrue($security['destinationStrictlyMatches']);
        self::assertTrue($security['rejectUnsolicitedResponsesWithInResponseTo']);
        self::assertFalse($security['requestedAuthnContext']);
        self::assertSame('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', $security['signatureAlgorithm']);
        self::assertSame('http://www.w3.org/2001/04/xmlenc#sha256', $security['digestAlgorithm']);
        self::assertTrue($security['wantXMLValidation']);
    }

    public function testStrictMode(): void
    {
        $settings = (new SettingsFactory())->create($this->sp(), $this->idp());

        self::assertTrue($settings->isStrict());
        self::assertFalse($settings->isDebugActive());
    }

    public function testConfigurableFlagsFollowSpConfig(): void
    {
        $sp = new SpConfig(
            self::SP_ENTITY,
            self::ACS,
            certificate: KeyMaterial::certificate(KeyMaterial::SP),
            privateKey: KeyMaterial::privateKey(KeyMaterial::SP),
            signAuthnRequests: true,
            requireEncryptedAssertions: true,
            wantMessagesSigned: true
        );

        $security = (new SettingsFactory())->create($sp, $this->idp())->getSecurityData();

        self::assertTrue($security['wantMessagesSigned']);
        self::assertTrue($security['wantAssertionsEncrypted']);
        self::assertTrue($security['authnRequestsSigned']);
        self::assertTrue($security['wantAssertionsSigned']);
    }

    public function testSpAndIdpSections(): void
    {
        $settings = (new SettingsFactory())->create($this->sp(), $this->idp());
        $sp = $settings->getSPData();
        $idp = $settings->getIdPData();

        self::assertSame(self::SP_ENTITY, $sp['entityId']);
        self::assertSame(self::ACS, $sp['assertionConsumerService']['url']);
        self::assertSame(Constants::BINDING_HTTP_POST, $sp['assertionConsumerService']['binding']);
        self::assertSame(Constants::NAMEID_UNSPECIFIED, $sp['NameIDFormat']);
        self::assertSame(self::IDP_ENTITY, $idp['entityId']);
        self::assertSame(self::SSO, $idp['singleSignOnService']['url']);
        self::assertSame(Constants::BINDING_HTTP_REDIRECT, $idp['singleSignOnService']['binding']);
    }

    public function testAllIdpSigningCertificates(): void
    {
        $certs = [
            KeyMaterial::certificateBase64(KeyMaterial::IDP),
            KeyMaterial::certificateBase64(KeyMaterial::IDP_ROLLOVER),
        ];
        $idp = new IdpMetadata(self::IDP_ENTITY, self::SSO, $certs);

        $array = (new SettingsFactory())->toArray($this->sp(), $idp);
        $signing = (new SettingsFactory())->create($this->sp(), $idp)->getIdPData()['x509certMulti']['signing'];

        self::assertSame($certs, $array['idp']['x509certMulti']['signing']);
        self::assertCount(2, $signing);
        self::assertStringContainsString('BEGIN CERTIFICATE', $signing[0]);
    }

    public function testNoSpKeyMeansNoSigning(): void
    {
        $settings = (new SettingsFactory())->create($this->sp(), $this->idp());
        $array = (new SettingsFactory())->toArray($this->sp(), $this->idp());

        self::assertArrayNotHasKey('privateKey', $array['sp']);
        self::assertArrayNotHasKey('x509cert', $array['sp']);
        self::assertEmpty($settings->getSPkey());
        self::assertEmpty($settings->getSPcert());
        self::assertFalse($settings->checkSPCerts());
        self::assertFalse($settings->getSecurityData()['authnRequestsSigned']);
    }

    public function testSpKeyPassedWhenSet(): void
    {
        $sp = new SpConfig(
            self::SP_ENTITY,
            self::ACS,
            certificate: KeyMaterial::certificate(KeyMaterial::SP),
            privateKey: KeyMaterial::privateKey(KeyMaterial::SP)
        );

        $settings = (new SettingsFactory())->create($sp, $this->idp());

        self::assertTrue($settings->checkSPCerts());
        self::assertFalse($settings->getSecurityData()['authnRequestsSigned']);
    }

    public function testCreateForSpSkipsIdpValidation(): void
    {
        $settings = (new SettingsFactory())->createForSp($this->sp());

        self::assertSame(self::SP_ENTITY, $settings->getSPData()['entityId']);
        self::assertTrue($settings->getSecurityData()['wantAssertionsSigned']);
    }

    private function sp(): SpConfig
    {
        return new SpConfig(self::SP_ENTITY, self::ACS);
    }

    private function idp(): IdpMetadata
    {
        return new IdpMetadata(self::IDP_ENTITY, self::SSO, [KeyMaterial::certificateBase64(KeyMaterial::IDP)]);
    }
}
