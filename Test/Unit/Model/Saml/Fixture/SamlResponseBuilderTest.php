<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml\Fixture;

use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class SamlResponseBuilderTest extends TestCase
{
    private const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
    private const INSTANT = 'Y-m-d\TH:i:s\Z';

    public function testSignedAssertionVerifiesWithIdpCertificate(): void
    {
        $doc = $this->decode(
            SamlResponseBuilder::create()->inResponseTo('_req1')->attribute('groups', 'admins', 'staff')->build()
        );

        $this->assertTrue($this->verifies($this->assertion($doc), KeyMaterial::IDP));
        $this->assertFalse($this->verifies($this->assertion($doc), KeyMaterial::ATTACKER));
        $this->assertSame('_req1', $doc->documentElement->getAttribute('InResponseTo'));
        $this->assertSame(2, $doc->getElementsByTagNameNS(self::NS_SAML, 'AttributeValue')->length);
    }

    public function testOutputIsSchemaValid(): void
    {
        $xml = base64_decode(SamlResponseBuilder::create()->signResponse()->attribute('email', 'a@b.c')->build());

        $this->assertInstanceOf(\DOMDocument::class, Utils::validateXML($xml, 'saml-schema-protocol-2.0.xsd'));
    }

    public function testSignedResponseAndAssertionBothVerify(): void
    {
        $doc = $this->decode(SamlResponseBuilder::create()->signResponse()->build());

        $this->assertTrue($this->verifies($doc->documentElement, KeyMaterial::IDP));
        $this->assertTrue($this->verifies($this->assertion($doc), KeyMaterial::IDP));
    }

    public function testSignWithChosenKey(): void
    {
        $doc = $this->decode(SamlResponseBuilder::create()->signWith(KeyMaterial::ATTACKER)->build());

        $this->assertTrue($this->verifies($this->assertion($doc), KeyMaterial::ATTACKER));
        $this->assertFalse($this->verifies($this->assertion($doc), KeyMaterial::IDP));
    }

    public function testBeforeSignEditIsCoveredBySignature(): void
    {
        $doc = $this->decode(SamlResponseBuilder::create()->beforeSign(static function (\DOMDocument $doc): void {
            $doc->getElementsByTagNameNS(self::NS_SAML, 'NameID')->item(0)->nodeValue = 'edited@example.com';
        })->build());

        $nameId = $doc->getElementsByTagNameNS(self::NS_SAML, 'NameID')->item(0);
        $this->assertSame('edited@example.com', $nameId->nodeValue);
        $this->assertTrue($this->verifies($this->assertion($doc), KeyMaterial::IDP));
    }

    public function testUnsignedAssertionHasNoSignature(): void
    {
        $doc = $this->decode(SamlResponseBuilder::create()->signAssertion(false)->build());

        $this->assertSame(0, $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->length);
    }

    public function testTamperedOutputFailsVerification(): void
    {
        $doc = $this->decode(
            SamlResponseBuilder::create()
                ->tamper(static function (\DOMDocument $doc): void {
                    $doc->getElementsByTagNameNS(self::NS_SAML, 'NameID')->item(0)->nodeValue = 'root@example.com';
                })
                ->build()
        );

        $nameId = $doc->getElementsByTagNameNS(self::NS_SAML, 'NameID')->item(0)->nodeValue;
        $this->assertSame('root@example.com', $nameId);
        $this->assertFalse($this->verifies($this->assertion($doc), KeyMaterial::IDP));
    }

    public function testSha1Algorithms(): void
    {
        $doc = $this->decode(
            SamlResponseBuilder::create()->algorithms(XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1)->build()
        );

        $xpath = $this->xpath($doc);
        $this->assertSame(XMLSecurityKey::RSA_SHA1, $xpath->evaluate('string(//ds:SignatureMethod/@Algorithm)'));
        $this->assertSame(XMLSecurityDSig::SHA1, $xpath->evaluate('string(//ds:DigestMethod/@Algorithm)'));
        $this->assertTrue($this->verifies($this->assertion($doc), KeyMaterial::IDP));
    }

    public function testEncryptedAssertionHidesPlaintextAndDecryptsToSignedAssertion(): void
    {
        $doc = $this->decode(
            SamlResponseBuilder::create()->nameId('secret-subject')->encryptTo(KeyMaterial::SP)->build()
        );

        $this->assertSame(1, $doc->getElementsByTagNameNS(self::NS_SAML, 'EncryptedAssertion')->length);
        $this->assertSame(0, $doc->getElementsByTagNameNS(self::NS_SAML, 'Assertion')->length);
        $this->assertStringNotContainsString('secret-subject', (string)$doc->saveXML());
        $this->assertStringNotContainsString(':NameID', (string)$doc->saveXML());
        $this->assertSame(
            XMLSecurityKey::RSA_OAEP_MGF1P,
            $this->xpath($doc)->evaluate('string(//xenc:EncryptedKey/xenc:EncryptionMethod/@Algorithm)')
        );

        $key = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, ['type' => 'private']);
        $key->loadKey(KeyMaterial::privateKey(KeyMaterial::SP));
        $encryptedData = $this->xpath($doc)->query('//xenc:EncryptedData')->item(0);
        $assertion = Utils::decryptElement($encryptedData, $key, false);

        $nameId = $assertion->getElementsByTagNameNS(self::NS_SAML, 'NameID')->item(0)->nodeValue;
        $this->assertSame('secret-subject', $nameId);
        $this->assertTrue($this->verifies($assertion, KeyMaterial::IDP));
    }

    public function testRsa15KeyTransport(): void
    {
        $doc = $this->decode(
            SamlResponseBuilder::create()->encryptTo(KeyMaterial::SP, XMLSecurityKey::RSA_1_5)->build()
        );

        $this->assertSame(
            XMLSecurityKey::RSA_1_5,
            $this->xpath($doc)->evaluate('string(//xenc:EncryptedKey/xenc:EncryptionMethod/@Algorithm)')
        );
    }

    public function testTimestampsAreOffsetsFromNow(): void
    {
        $now = 1_800_000_000;
        $xpath = $this->xpath($this->decode(
            SamlResponseBuilder::create($now)->issueInstantOffset(-10)->notBeforeOffset(-20)->notOnOrAfterOffset(30)
                ->build()
        ));

        $this->assertSame(gmdate(self::INSTANT, $now - 10), $xpath->evaluate('string(//saml:Assertion/@IssueInstant)'));
        $this->assertSame(gmdate(self::INSTANT, $now - 20), $xpath->evaluate('string(//saml:Conditions/@NotBefore)'));
        $this->assertSame(
            gmdate(self::INSTANT, $now + 30),
            $xpath->evaluate('string(//saml:SubjectConfirmationData/@NotOnOrAfter)')
        );
    }

    public function testUnknownKeyMaterialIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        KeyMaterial::privateKey('nope');
    }

    public function testMetadataTemplatesHaveCertPlaceholders(): void
    {
        $dir = dirname(__DIR__) . '/_files/';
        foreach (glob($dir . '*.xml') as $file) {
            $this->assertStringContainsString('%SIGNING_CERT%', (string)file_get_contents($file), basename($file));
        }
        $cert = KeyMaterial::certificateBase64(KeyMaterial::IDP);
        $this->assertMatchesRegularExpression('#^[A-Za-z0-9+/]+=*$#', $cert);
        $this->assertNotFalse(openssl_x509_read(Utils::formatCert($cert)));
    }

    /**
     * Verify the signature directly under `$element` (reference digest + signature value).
     *
     * @param \DOMElement $element
     * @param string $certName
     * @return bool
     */
    private function verifies(\DOMElement $element, string $certName): bool
    {
        $doc = new \DOMDocument();
        $doc->appendChild($doc->importNode($element, true));
        $dsig = new XMLSecurityDSig();
        $dsig->idKeys = ['ID'];
        $signature = $this->xpath($doc)->query('/*/ds:Signature')->item(0);
        if ($signature === null) {
            return false;
        }
        $dsig->sigNode = $signature;
        $dsig->canonicalizeSignedInfo();
        try {
            $dsig->validateReference();
        } catch (\Exception $e) {
            return false;
        }
        $key = $dsig->locateKey();
        $key->loadKey(KeyMaterial::certificate($certName), false, true);
        return $dsig->verify($key) === 1;
    }

    private function decode(string $samlResponse): \DOMDocument
    {
        $doc = new \DOMDocument();
        $doc->loadXML(base64_decode($samlResponse, true));
        return $doc;
    }

    private function assertion(\DOMDocument $doc): \DOMElement
    {
        return $doc->getElementsByTagNameNS(self::NS_SAML, 'Assertion')->item(0);
    }

    private function xpath(\DOMDocument $doc): \DOMXPath
    {
        $xpath = new \DOMXPath($doc);
        $xpath->registerNamespace('ds', XMLSecurityDSig::XMLDSIGNS);
        $xpath->registerNamespace('xenc', 'http://www.w3.org/2001/04/xmlenc#');
        $xpath->registerNamespace('saml', self::NS_SAML);
        return $xpath;
    }
}
