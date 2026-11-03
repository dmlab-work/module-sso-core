<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;
use DmLab\SsoCore\Model\Saml\AuthnRequestFactory;
use DmLab\SsoCore\Model\Saml\IdpMetadata;
use DmLab\SsoCore\Model\Saml\SettingsFactory;
use DmLab\SsoCore\Model\Saml\SpConfig;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\KeyMaterial;
use OneLogin\Saml2\Constants;
use PHPUnit\Framework\TestCase;

class AuthnRequestFactoryTest extends TestCase
{
    private const SP_ENTITY = 'https://magento.example.com/sso/saml/metadata';
    private const ACS = 'https://magento.example.com/sso/saml/acs';
    private const IDP_ENTITY = 'https://keycloak.example.com/realms/magento';
    private const SSO = 'https://keycloak.example.com/realms/magento/protocol/saml';
    private const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

    public function testUrlTargetsIdpSsoEndpoint(): void
    {
        $request = $this->factory()->create($this->sp(), $this->idp());
        $parts = parse_url($request->getUrl());

        self::assertInstanceOf(SamlRequestStateInterface::class, $request);
        self::assertSame('https', $parts['scheme']);
        self::assertSame('keycloak.example.com', $parts['host']);
        self::assertSame('/realms/magento/protocol/saml', $parts['path']);
        self::assertSame(self::IDP_ENTITY, $request->getIdpEntityId());
        self::assertSame($request->getRelayState(), $this->query($request->getUrl())['RelayState']);
    }

    public function testAuthnRequestXml(): void
    {
        $sp = new SpConfig(self::SP_ENTITY, self::ACS, Constants::NAMEID_EMAIL_ADDRESS);
        $request = $this->factory()->create($sp, $this->idp());
        $xml = $this->authnRequest($request->getUrl());
        $root = $xml->documentElement;
        $xpath = $this->xpath($xml);

        self::assertSame('AuthnRequest', $root->localName);
        self::assertNotSame('', $request->getRequestId());
        self::assertSame($request->getRequestId(), $root->getAttribute('ID'));
        self::assertSame(self::SSO, $root->getAttribute('Destination'));
        self::assertSame(self::ACS, $root->getAttribute('AssertionConsumerServiceURL'));
        self::assertSame(Constants::BINDING_HTTP_POST, $root->getAttribute('ProtocolBinding'));
        self::assertSame(self::SP_ENTITY, $xpath->query('saml:Issuer')->item(0)->textContent);
        self::assertSame(
            Constants::NAMEID_EMAIL_ADDRESS,
            $xpath->query('samlp:NameIDPolicy')->item(0)->getAttribute('Format')
        );
        self::assertSame(0, $xpath->query('samlp:RequestedAuthnContext')->length);
        self::assertSame(0, $xpath->query('//ds:Signature')->length);
    }

    public function testRelayStateIsUniqueAndUrlSafe(): void
    {
        $factory = $this->factory();
        $relayStates = [];
        $requestIds = [];
        for ($i = 0; $i < 20; $i++) {
            $request = $factory->create($this->sp(), $this->idp());
            self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/', $request->getRelayState());
            $relayStates[] = $request->getRelayState();
            $requestIds[] = $request->getRequestId();
        }

        self::assertCount(20, array_unique($relayStates));
        self::assertCount(20, array_unique($requestIds));
    }

    public function testUnsignedRequestHasNoSignatureParams(): void
    {
        $query = $this->query($this->factory()->create($this->sp(), $this->idp())->getUrl());

        self::assertArrayHasKey('SAMLRequest', $query);
        self::assertArrayNotHasKey('SigAlg', $query);
        self::assertArrayNotHasKey('Signature', $query);
    }

    public function testSignedRequestSignatureVerifiesWithSpCertificate(): void
    {
        $sp = new SpConfig(
            self::SP_ENTITY,
            self::ACS,
            certificate: KeyMaterial::certificate(KeyMaterial::SP),
            privateKey: KeyMaterial::privateKey(KeyMaterial::SP),
            signAuthnRequests: true
        );
        $url = $this->factory()->create($sp, $this->idp())->getUrl();
        $query = $this->query($url);

        self::assertSame(self::RSA_SHA256, $query['SigAlg']);
        self::assertSame(1, $this->verify($url, KeyMaterial::certificate(KeyMaterial::SP)));
        self::assertSame(0, $this->verify($url, KeyMaterial::certificate(KeyMaterial::ATTACKER)));
    }

    private function verify(string $url, string $certificate): int
    {
        $raw = [];
        foreach (explode('&', (string)parse_url($url, PHP_URL_QUERY)) as $pair) {
            [$name, $value] = explode('=', $pair, 2);
            $raw[$name] = $value;
        }
        $signedPart = 'SAMLRequest=' . $raw['SAMLRequest'] . '&RelayState=' . $raw['RelayState']
            . '&SigAlg=' . $raw['SigAlg'];

        return openssl_verify(
            $signedPart,
            base64_decode(urldecode($raw['Signature']), true),
            $certificate,
            OPENSSL_ALGO_SHA256
        );
    }

    /**
     * @return array<string,string>
     */
    private function query(string $url): array
    {
        parse_str((string)parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    private function authnRequest(string $url): \DOMDocument
    {
        $xml = gzinflate(base64_decode($this->query($url)['SAMLRequest'], true));
        $document = new \DOMDocument();
        self::assertTrue($document->loadXML($xml));

        return $document;
    }

    private function xpath(\DOMDocument $document): \DOMXPath
    {
        $xpath = new \DOMXPath($document);
        $xpath->registerNamespace('samlp', Constants::NS_SAMLP);
        $xpath->registerNamespace('saml', Constants::NS_SAML);
        $xpath->registerNamespace('ds', Constants::NS_DS);

        return $xpath;
    }

    private function factory(): AuthnRequestFactory
    {
        return new AuthnRequestFactory(new SettingsFactory());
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
