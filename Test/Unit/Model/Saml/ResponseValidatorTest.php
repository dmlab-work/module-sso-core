<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;
use DmLab\SsoCore\Api\SamlReplayGuardInterface;
use DmLab\SsoCore\Exception\SamlReplayException;
use DmLab\SsoCore\Exception\SamlResponseException;
use DmLab\SsoCore\Model\Saml\AuthnRequest;
use DmLab\SsoCore\Model\Saml\IdpMetadata;
use DmLab\SsoCore\Model\Saml\ResponseValidator;
use DmLab\SsoCore\Model\Saml\SamlAssertion;
use DmLab\SsoCore\Model\Saml\SettingsFactory;
use DmLab\SsoCore\Model\Saml\SpConfig;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\KeyMaterial;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\SamlResponseBuilder as Builder;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class ResponseValidatorTest extends TestCase
{
    private const REQUEST_ID = '_req0123456789abcdef';
    private const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
    private const NS_XENC = 'http://www.w3.org/2001/04/xmlenc#';

    /** @var array<string, int> */
    private array $guardCalls = [];

    /** @var array<string, mixed> */
    private array $server = [];

    protected function setUp(): void
    {
        $this->server = $_SERVER;
        $this->guardCalls = [];
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->server;
        Utils::setBaseURL('');
    }

    public function testAcceptsSignedAssertion(): void
    {
        $now = time();
        $response = Builder::create($now)->inResponseTo(self::REQUEST_ID)
            ->assertionId('_assertion1')
            ->attribute('email', 'jane@example.com')
            ->attribute('groups', 'admins', 'staff')
            ->build();

        $assertion = $this->validator()->validate($response, $this->sp(), $this->idp(), $this->state(), $now);

        self::assertSame(Builder::ISSUER, $assertion->getIssuer());
        self::assertSame('jane@example.com', $assertion->getNameId());
        self::assertSame(Builder::NAMEID_EMAIL, $assertion->getNameIdFormat());
        self::assertNotNull($assertion->getSessionIndex());
        self::assertSame(
            ['email' => ['jane@example.com'], 'groups' => ['admins', 'staff']],
            $assertion->getAttributes()
        );
        self::assertSame('_assertion1', $assertion->getAssertionId());
        self::assertSame($now + 300, $assertion->getNotOnOrAfter());
        self::assertSame($now, $assertion->getIssueInstant());
        self::assertSame(self::REQUEST_ID, $assertion->getInResponseTo());
        // max(NotOnOrAfter, IssueInstant + 600) + 180
        self::assertSame([Builder::ISSUER . '|_assertion1' => $now + 780], $this->guardCalls);
    }

    public function testAcceptsSignedResponseAndSignedAssertion(): void
    {
        $sp = $this->sp(wantMessagesSigned: true);
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->signResponse()->build();

        self::assertInstanceOf(SamlAssertion::class, $this->validate($response, $sp));
    }

    public function testAcceptsAudienceRestrictionListingSeveralAudiences(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)
            ->beforeSign(static function (\DOMDocument $doc): void {
                $restriction = $doc->getElementsByTagNameNS(self::NS_SAML, 'AudienceRestriction')->item(0);
                $restriction->insertBefore(
                    $doc->createElementNS(self::NS_SAML, 'saml:Audience', 'https://other.example.com'),
                    $restriction->firstChild
                );
            })
            ->build();

        self::assertInstanceOf(SamlAssertion::class, $this->validate($response));
    }

    public function testAcceptsEncryptedAssertion(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->nameId('enc@example.com')
            ->encryptTo(KeyMaterial::SP)->build();

        self::assertSame('enc@example.com', $this->validate($response, $this->sp(withKey: true))->getNameId());
        $required = $this->sp(withKey: true, requireEncrypted: true);
        $again = Builder::create()->inResponseTo(self::REQUEST_ID)->encryptTo(KeyMaterial::SP)->build();
        self::assertInstanceOf(SamlAssertion::class, $this->validate($again, $required));
    }

    public function testAcceptsEncryptedAssertionInSignedResponse(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->encryptTo(KeyMaterial::SP)->signResponse()
            ->build();

        self::assertInstanceOf(SamlAssertion::class, $this->validate($response, $this->sp(withKey: true)));
    }

    public function testAcceptsRolloverCertificate(): void
    {
        $idp = new IdpMetadata(Builder::ISSUER, 'https://idp.example.com/sso', [
            KeyMaterial::certificateBase64(KeyMaterial::IDP),
            KeyMaterial::certificateBase64(KeyMaterial::IDP_ROLLOVER),
        ]);
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->signWith(KeyMaterial::IDP_ROLLOVER)->build();

        self::assertInstanceOf(SamlAssertion::class, $this->validate($response, idp: $idp));
    }

    public function testAcceptsNotOnOrAfterWithinSkew(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->notOnOrAfterOffset(-100)->build();

        self::assertInstanceOf(SamlAssertion::class, $this->validate($response));
    }

    public function testAcceptsUnsolicitedWhenIdpInitiatedAllowed(): void
    {
        $response = Builder::create()->build();

        $assertion = $this->validate($response, $this->sp(allowIdpInitiated: true), state: null);

        self::assertNull($assertion->getInResponseTo());
    }

    public function testAcceptsAcsWithPortAndTrailingSlash(): void
    {
        $acs = 'https://shop.example.com:8443/sso/saml/acs/';
        $sp = new SpConfig(Builder::AUDIENCE, $acs);
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->destination($acs)->recipient($acs)->build();

        self::assertInstanceOf(SamlAssertion::class, $this->validate($response, $sp));
    }

    /**
     * @return array<string, array{0: callable(Builder): Builder, 1: string}>
     */
    public static function rejectedProvider(): array
    {
        $editFirst = static fn (string $tag, string $value): \Closure =>
            static function (\DOMDocument $doc) use ($tag, $value): void {
                $doc->getElementsByTagNameNS(self::NS_SAML, $tag)->item(0)->nodeValue = $value;
            };

        $confirmationData = static fn (\Closure $edit): \Closure =>
            static function (\DOMDocument $doc) use ($edit): void {
                $edit($doc->getElementsByTagNameNS(self::NS_SAML, 'SubjectConfirmationData')->item(0));
            };
        $forgeAssertion = static fn (bool $hideSigned): \Closure =>
            static function (\DOMDocument $doc) use ($hideSigned): void {
                $signed = $doc->getElementsByTagNameNS(self::NS_SAML, 'Assertion')->item(0);
                $forged = $signed->cloneNode(true);
                $signature = $forged->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->item(0);
                $forged->removeChild($signature);
                $forged->setAttribute('ID', '_forged');
                $forged->getElementsByTagNameNS(self::NS_SAML, 'NameID')->item(0)->nodeValue = 'root@example.com';
                $signed->parentNode->insertBefore($forged, $signed);
                if ($hideSigned) {
                    $extensions = $doc->createElementNS('urn:oasis:names:tc:SAML:2.0:protocol', 'samlp:Extensions');
                    $doc->documentElement->insertBefore($extensions, $doc->documentElement->firstChild->nextSibling);
                    $extensions->appendChild($signed);
                }
            };

        $encryptedKey = static fn (\Closure $edit): \Closure =>
            static function (\DOMDocument $doc) use ($edit): void {
                $edit($doc->getElementsByTagNameNS(self::NS_XENC, 'EncryptedKey')->item(0));
            };
        $rsa15 = static fn (Builder $b): Builder => $b->encryptTo(KeyMaterial::SP, XMLSecurityKey::RSA_1_5);
        $secondRestriction = static function (\DOMDocument $doc): void {
            $conditions = $doc->getElementsByTagNameNS(self::NS_SAML, 'Conditions')->item(0);
            $restriction = $conditions->appendChild($doc->createElementNS(self::NS_SAML, 'saml:AudienceRestriction'));
            $restriction->appendChild(
                $doc->createElementNS(self::NS_SAML, 'saml:Audience', 'https://other.example.com')
            );
        };
        $rsaDataWithoutKeyInfo = static function (\DOMDocument $doc): void {
            $doc->getElementsByTagNameNS(self::NS_XENC, 'EncryptionMethod')
                ->item(0)->setAttribute('Algorithm', XMLSecurityKey::RSA_SHA256);
            $keyInfo = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'KeyInfo')->item(0);
            $keyInfo->parentNode->removeChild($keyInfo);
        };
        $certKeyInfoWithoutMethod = static function (\DOMDocument $doc): void {
            $method = $doc->getElementsByTagNameNS(self::NS_XENC, 'EncryptionMethod')->item(0);
            $method->parentNode->removeChild($method);
            $keyInfo = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'KeyInfo')->item(0);
            while ($keyInfo->firstChild !== null) {
                $keyInfo->removeChild($keyInfo->firstChild);
            }
            $pem = KeyMaterial::certificate(KeyMaterial::SP);
            $der = preg_replace('/-----[^-]+-----|\s/', '', $pem);
            $x509 = $keyInfo->appendChild($doc->createElementNS(XMLSecurityDSig::XMLDSIGNS, 'ds:X509Data'));
            $x509->appendChild($doc->createElementNS(XMLSecurityDSig::XMLDSIGNS, 'ds:X509Certificate', $der));
        };
        $rsa15EncryptedId = static function (\DOMDocument $doc): void {
            $nameId = $doc->getElementsByTagNameNS(self::NS_SAML, 'NameID')->item(0);
            $symmetric = new XMLSecurityKey(XMLSecurityKey::AES256_CBC);
            $symmetric->generateSessionKey();
            $transport = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, ['type' => 'public']);
            $transport->loadKey(KeyMaterial::certificate(KeyMaterial::SP), false, true);
            $enc = new XMLSecEnc();
            $enc->setNode($nameId);
            $enc->type = XMLSecEnc::Element;
            $enc->encryptKey($transport, $symmetric);
            $encryptedId = $doc->createElementNS(self::NS_SAML, 'saml:EncryptedID');
            $encryptedId->appendChild($doc->importNode($enc->encryptNode($symmetric, false), true));
            $nameId->parentNode->replaceChild($encryptedId, $nameId);
        };

        return [
            'RSA-1_5 EncryptedKey in a foreign namespace' => [
                static fn (Builder $b) => $rsa15($b)->tamper($encryptedKey(static function (\DOMElement $key): void {
                    $foreign = $key->ownerDocument->createElementNS('urn:example:foreign', 'f:EncryptedKey');
                    while ($key->firstChild !== null) {
                        $foreign->appendChild($key->firstChild);
                    }
                    $key->parentNode->replaceChild($foreign, $key);
                })),
                'weak_key_transport',
            ],
            'RSA-1_5 EncryptionMethod listed before OAEP' => [
                static fn (Builder $b) => $rsa15($b)->tamper($encryptedKey(static function (\DOMElement $key): void {
                    $oaep = $key->ownerDocument->createElementNS(self::NS_XENC, 'xenc:EncryptionMethod');
                    $oaep->setAttribute('Algorithm', XMLSecurityKey::RSA_OAEP_MGF1P);
                    $key->insertBefore($oaep, $key->firstChild->nextSibling);
                })),
                'weak_key_transport',
            ],
            'RSA-1_5 directly on EncryptedData' => [
                static fn (Builder $b) => $b->encryptTo(KeyMaterial::SP)->tamper(
                    static fn (\DOMDocument $doc) => $doc->getElementsByTagNameNS(self::NS_XENC, 'EncryptionMethod')
                        ->item(0)->setAttribute('Algorithm', XMLSecurityKey::RSA_1_5)
                ),
                'weak_data_encryption',
            ],
            'RSA signature algorithm on EncryptedData without KeyInfo' => [
                static fn (Builder $b) => $b->encryptTo(KeyMaterial::SP)->tamper($rsaDataWithoutKeyInfo),
                'weak_data_encryption',
            ],
            'EncryptedData without EncryptionMethod, X509Certificate KeyInfo' => [
                static fn (Builder $b) => $b->encryptTo(KeyMaterial::SP)->tamper($certKeyInfoWithoutMethod),
                'decryption_failed',
            ],
            'RSA-1_5 EncryptedID inside an OAEP-encrypted assertion' => [
                static fn (Builder $b) => $b->encryptTo(KeyMaterial::SP)->beforeSign($rsa15EncryptedId),
                'nested_encryption',
            ],
            'Recipient extends the ACS URL' => [
                static fn (Builder $b) => $b->recipient(Builder::ACS_URL . '/other'),
                'invalid_subject_confirmation',
            ],
            'no AudienceRestriction' => [
                static fn (Builder $b) => $b->beforeSign(static function (\DOMDocument $doc): void {
                    $restriction = $doc->getElementsByTagNameNS(self::NS_SAML, 'AudienceRestriction')->item(0);
                    $restriction->parentNode->removeChild($restriction);
                }),
                'wrong_audience',
            ],
            'second AudienceRestriction excludes the SP' => [
                static fn (Builder $b) => $b->beforeSign($secondRestriction),
                'wrong_audience',
            ],
            'signed confirmation without InResponseTo, envelope matches' => [
                static fn (Builder $b) => $b->inResponseTo(null)->tamper(
                    static fn (\DOMDocument $doc) => $doc->documentElement
                        ->setAttribute('InResponseTo', self::REQUEST_ID)
                ),
                'wrong_in_response_to',
            ],
            'forged assertion beside the signed one' => [
                static fn (Builder $b) => $b->tamper($forgeAssertion(false)),
                'wrong_assertion_count',
            ],
            'signed assertion hidden in Extensions' => [
                static fn (Builder $b) => $b->tamper($forgeAssertion(true)),
                'wrong_assertion_count',
            ],
            'subject confirmation without NotOnOrAfter' => [
                static fn (Builder $b) => $b->beforeSign($confirmationData(
                    static fn (\DOMElement $data) => $data->removeAttribute('NotOnOrAfter')
                )),
                'invalid_subject_confirmation',
            ],
            'subject confirmation without Recipient' => [
                static fn (Builder $b) => $b->beforeSign($confirmationData(
                    static fn (\DOMElement $data) => $data->removeAttribute('Recipient')
                )),
                'invalid_subject_confirmation',
            ],
            'subject confirmation expired, Conditions valid' => [
                static fn (Builder $b) => $b->beforeSign($confirmationData(
                    static fn (\DOMElement $data) => $data->setAttribute(
                        'NotOnOrAfter',
                        gmdate('Y-m-d\TH:i:s\Z', time() - 200)
                    )
                )),
                'invalid_subject_confirmation',
            ],
            'SHA-1 signature in an encrypted assertion' => [
                static fn (Builder $b) => $b->algorithms(XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1)
                    ->encryptTo(KeyMaterial::SP),
                'weak_algorithm',
            ],
            'tampered attribute' => [
                static fn (Builder $b) => $b->attribute('groups', 'staff')
                    ->tamper($editFirst('AttributeValue', 'admins')),
                'invalid_signature',
            ],
            'tampered NameID' => [
                static fn (Builder $b) => $b->tamper($editFirst('NameID', 'root@example.com')),
                'invalid_signature',
            ],
            'expired beyond skew' => [static fn (Builder $b) => $b->notOnOrAfterOffset(-200), 'expired'],
            'NotBefore in the future' => [static fn (Builder $b) => $b->notBeforeOffset(400), 'not_yet_valid'],
            'wrong audience' => [static fn (Builder $b) => $b->audience('https://other.example.com'), 'wrong_audience'],
            'wrong destination' => [
                static fn (Builder $b) => $b->destination('https://shop.example.com/other/acs'),
                'wrong_destination',
            ],
            'wrong recipient' => [
                static fn (Builder $b) => $b->recipient('https://evil.example.com/acs'),
                'invalid_subject_confirmation',
            ],
            'wrong issuer' => [static fn (Builder $b) => $b->issuer('https://evil.example.com'), 'wrong_issuer'],
            'InResponseTo is another request' => [
                static fn (Builder $b) => $b->inResponseTo('_another'),
                'wrong_in_response_to',
            ],
            'no InResponseTo for a solicited request' => [
                static fn (Builder $b) => $b->inResponseTo(null),
                'wrong_in_response_to',
            ],
            'unsigned assertion in a signed response' => [
                static fn (Builder $b) => $b->signAssertion(false)->signResponse(),
                'unsigned_assertion',
            ],
            'no signature' => [static fn (Builder $b) => $b->signAssertion(false), 'missing_signature'],
            'signed by the attacker' => [
                static fn (Builder $b) => $b->signWith(KeyMaterial::ATTACKER),
                'invalid_signature',
            ],
            'SHA-1 signature' => [
                static fn (Builder $b) => $b->algorithms(XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1),
                'weak_algorithm',
            ],
            'SHA-1 digest only' => [
                static fn (Builder $b) => $b->algorithms(XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA1),
                'weak_algorithm',
            ],
            'RSA-1_5 key transport' => [
                static fn (Builder $b) => $b->encryptTo(KeyMaterial::SP, XMLSecurityKey::RSA_1_5),
                'weak_key_transport',
            ],
            'non-Success status' => [
                static fn (Builder $b) => $b->status('urn:oasis:names:tc:SAML:2.0:status:Responder'),
                'status_responder',
            ],
            'version mismatch status' => [
                static fn (Builder $b) => $b->status('urn:oasis:names:tc:SAML:2.0:status:VersionMismatch'),
                'status_version_mismatch',
            ],
            'assertion too old' => [static fn (Builder $b) => $b->issueInstantOffset(-1000), 'assertion_too_old'],
            'issued in the future' => [static fn (Builder $b) => $b->issueInstantOffset(400), 'issued_in_future'],
            'transient NameID' => [
                static fn (Builder $b) => $b->nameId('_t1', Constants::NAMEID_TRANSIENT),
                'transient_name_id',
            ],
            'empty NameID' => [static fn (Builder $b) => $b->nameId(''), 'missing_name_id'],
        ];
    }

    /**
     * @param callable(Builder): Builder $configure
     * @param string $reason
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedProvider')]
    public function testRejects(callable $configure, string $reason): void
    {
        $response = $configure(Builder::create()->inResponseTo(self::REQUEST_ID))->build();

        $this->assertRejected($reason, fn () => $this->validate($response, $this->sp(withKey: true)));
        self::assertSame([], $this->guardCalls);
    }

    /**
     * @return array<string, array{int, ?string}>
     */
    public static function issueInstantProvider(): array
    {
        // maxAssertionAge 600 + skew 180 in the past, skew 180 in the future
        return [
            'oldest accepted' => [-780, null],
            'one second too old' => [-781, 'assertion_too_old'],
            'latest accepted' => [180, null],
            'one second in the future too far' => [181, 'issued_in_future'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('issueInstantProvider')]
    public function testIssueInstantLimits(int $offset, ?string $reason): void
    {
        $now = time();
        $response = Builder::create($now)->inResponseTo(self::REQUEST_ID)->issueInstantOffset($offset)->build();
        $validate = fn () => $this->validator()->validate($response, $this->sp(), $this->idp(), $this->state(), $now);

        if ($reason === null) {
            self::assertInstanceOf(SamlAssertion::class, $validate());
        } else {
            $this->assertRejected($reason, $validate);
        }
    }

    public function testRejectsUnsignedResponseWhenMessagesMustBeSigned(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->build();

        $sp = $this->sp(wantMessagesSigned: true);

        $this->assertRejected('unsigned_message', fn () => $this->validate($response, $sp));
    }

    public function testRejectsInvalidConfiguration(): void
    {
        $settings = $this->createStub(SettingsFactory::class);
        $settings->method('create')->willThrowException(new \RuntimeException('bad settings'));
        $validator = new ResponseValidator($settings, $this->createStub(SamlReplayGuardInterface::class));
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->build();

        $this->assertRejected(
            'invalid_configuration',
            fn () => $validator->validate($response, $this->sp(), $this->idp(), $this->state())
        );
    }

    public function testRejectsReplay(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->build();
        $this->validate($response);

        $this->assertRejected(SamlReplayException::REASON, fn () => $this->validate($response));
    }

    public function testRejectsStateForAnotherIdp(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->build();
        $state = new AuthnRequest('https://other/sso', 'relay', self::REQUEST_ID, 'https://other-idp.example.com');

        $this->assertRejected('state_idp_mismatch', fn () => $this->validate($response, state: $state));
    }

    public function testRejectsPlaintextWhenEncryptionRequired(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->build();
        $sp = $this->sp(withKey: true, requireEncrypted: true);

        $this->assertRejected('encryption_required', fn () => $this->validate($response, $sp));
    }

    public function testRejectsRsa15HiddenByRebindingTheXencPrefix(): void
    {
        $xml = base64_decode(Builder::create()->inResponseTo(self::REQUEST_ID)
            ->encryptTo(KeyMaterial::SP, XMLSecurityKey::RSA_1_5)->build());
        $xml = str_replace(['xenc:', 'xmlns:xenc='], ['e:', 'xmlns:e='], $xml);
        $xml = (string)preg_replace('/<samlp:Response /', '<samlp:Response xmlns:xenc="urn:example:foreign" ', $xml, 1);
        $xml = (string)preg_replace(
            '/(<e:EncryptedKey[^>]*>)/',
            '$1<ds:KeyInfo xmlns:ds="' . XMLSecurityDSig::XMLDSIGNS . '"><xenc:EncryptionMethod Algorithm="'
            . XMLSecurityKey::RSA_OAEP_MGF1P . '"/></ds:KeyInfo>',
            $xml,
            1
        );

        $this->assertRejected(
            'weak_key_transport',
            fn () => $this->validate(base64_encode($xml), $this->sp(withKey: true))
        );
    }

    public function testRejectsEncryptedAssertionWithoutSpKey(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->encryptTo(KeyMaterial::SP)->build();

        $this->assertRejected('decryption_failed', fn () => $this->validate($response));
    }

    public function testRejectsEncryptedAssertionForAnotherKey(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->encryptTo(KeyMaterial::ATTACKER)->build();

        $this->assertRejected('decryption_failed', fn () => $this->validate($response, $this->sp(withKey: true)));
    }

    public function testRejectsUnsolicitedWhenIdpInitiatedDisabled(): void
    {
        $response = Builder::create()->build();

        $this->assertRejected('unsolicited_response', fn () => $this->validate($response, state: null));
    }

    public function testRejectsUnsolicitedWithInResponseTo(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)->build();
        $sp = $this->sp(allowIdpInitiated: true);

        $this->assertRejected('unsolicited_in_response_to', fn () => $this->validate($response, $sp, state: null));
    }

    public function testRejectsUnsolicitedWithInResponseToOnlyInSubjectConfirmation(): void
    {
        $response = Builder::create()->inResponseTo(self::REQUEST_ID)
            ->tamper(static fn (\DOMDocument $doc) => $doc->documentElement->removeAttribute('InResponseTo'))
            ->build();
        $sp = $this->sp(allowIdpInitiated: true);

        $this->assertRejected('unsolicited_in_response_to', fn () => $this->validate($response, $sp, state: null));
    }

    public function testRejectsInvalidBase64(): void
    {
        $this->assertRejected('invalid_encoding', fn () => $this->validate('not base64 at all!'));
    }

    public function testRejectsMalformedXml(): void
    {
        $this->assertRejected('invalid_xml', fn () => $this->validate(base64_encode('<samlp:Response')));
    }

    public function testRejectsDoctype(): void
    {
        $xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]>'
            . '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&x;</samlp:Response>';

        $this->assertRejected('doctype_forbidden', fn () => $this->validate(base64_encode($xml)));
    }

    public function testAcceptsBase64WithLineBreaks(): void
    {
        $response = chunk_split(Builder::create()->inResponseTo(self::REQUEST_ID)->build(), 76, "\r\n");

        self::assertInstanceOf(SamlAssertion::class, $this->validate($response));
    }

    public function testLibraryUrlStateIsRestoredAfterSuccessAndFailure(): void
    {
        $_SERVER['HTTP_HOST'] = 'original.test';
        $_SERVER['REQUEST_URI'] = '/original/path?x=1';
        $_SERVER['QUERY_STRING'] = 'x=1';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        unset($_SERVER['PATH_INFO'], $_SERVER['HTTPS']);
        $expected = array_intersect_key($_SERVER, array_flip(['REQUEST_URI', 'QUERY_STRING', 'SCRIPT_NAME']));

        $this->validate(Builder::create()->inResponseTo(self::REQUEST_ID)->build());
        $this->assertLibraryReset($expected);

        $this->assertRejected('wrong_audience', fn () => $this->validate(
            Builder::create()->inResponseTo(self::REQUEST_ID)->audience('https://other.example.com')->build()
        ));
        $this->assertLibraryReset($expected);
    }

    /**
     * @param array<string, mixed> $expected
     */
    private function assertLibraryReset(array $expected): void
    {
        self::assertNull(Utils::getBaseURLPath());
        self::assertSame('original.test', Utils::getSelfHost());
        self::assertSame('http', Utils::getSelfProtocol());
        self::assertSame($expected, array_intersect_key($_SERVER, $expected));
        self::assertArrayNotHasKey('PATH_INFO', $_SERVER);
    }

    private function assertRejected(string $reason, callable $call): void
    {
        try {
            $call();
        } catch (SamlResponseException $e) {
            self::assertSame($reason, $e->getReason(), $e->getMessage());
            return;
        }
        self::fail('Expected rejection with reason ' . $reason);
    }

    private function validate(
        string $response,
        ?SpConfig $sp = null,
        ?IdpMetadata $idp = null,
        ?SamlRequestStateInterface $state = new AuthnRequest('u', 'r', self::REQUEST_ID, Builder::ISSUER)
    ): SamlAssertion {
        return $this->validator()->validate($response, $sp ?? $this->sp(), $idp ?? $this->idp(), $state);
    }

    private function validator(): ResponseValidator
    {
        $guard = new class ($this) implements SamlReplayGuardInterface {
            public function __construct(private readonly ResponseValidatorTest $test)
            {
            }

            public function assertFirstUse(string $issuer, string $assertionId, int $expiresAt): void
            {
                $this->test->recordGuardCall($issuer . '|' . $assertionId, $expiresAt);
            }
        };

        return new ResponseValidator(new SettingsFactory(), $guard);
    }

    /**
     * In-memory replay guard with DbReplayGuard semantics.
     */
    public function recordGuardCall(string $key, int $expiresAt): void
    {
        if (isset($this->guardCalls[$key])) {
            throw new SamlReplayException();
        }
        $this->guardCalls[$key] = $expiresAt;
    }

    private function sp(
        bool $withKey = false,
        bool $requireEncrypted = false,
        bool $wantMessagesSigned = false,
        bool $allowIdpInitiated = false
    ): SpConfig {
        return new SpConfig(
            Builder::AUDIENCE,
            Builder::ACS_URL,
            Constants::NAMEID_UNSPECIFIED,
            $withKey ? KeyMaterial::certificate(KeyMaterial::SP) : null,
            $withKey ? KeyMaterial::privateKey(KeyMaterial::SP) : null,
            false,
            $requireEncrypted,
            $wantMessagesSigned,
            $allowIdpInitiated
        );
    }

    private function idp(): IdpMetadata
    {
        return new IdpMetadata(
            Builder::ISSUER,
            'https://idp.example.com/sso',
            [KeyMaterial::certificateBase64(KeyMaterial::IDP)]
        );
    }

    private function state(): AuthnRequest
    {
        return new AuthnRequest('u', 'r', self::REQUEST_ID, Builder::ISSUER);
    }
}
