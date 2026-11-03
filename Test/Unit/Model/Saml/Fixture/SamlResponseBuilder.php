<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml\Fixture;

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Fluent builder for a `samlp:Response` with one assertion; timestamps are offsets from "now".
 */
class SamlResponseBuilder
{
    public const ISSUER = 'https://idp.example.com/realms/magento';
    public const AUDIENCE = 'https://shop.example.com/sso/saml/metadata';
    public const ACS_URL = 'https://shop.example.com/sso/saml/acs';
    public const NAMEID_EMAIL = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
    public const STATUS_SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';

    private const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
    private const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';

    /** @var string */
    private string $issuer = self::ISSUER;
    /** @var string */
    private string $audience = self::AUDIENCE;
    /** @var string */
    private string $destination = self::ACS_URL;
    /** @var string */
    private string $recipient = self::ACS_URL;
    /** @var string|null */
    private ?string $inResponseTo = null;
    /** @var string */
    private string $nameId = 'jane@example.com';
    /** @var string */
    private string $nameIdFormat = self::NAMEID_EMAIL;
    /** @var string */
    private string $assertionId;
    /** @var string */
    private string $sessionIndex;

    /** @var array<string, string[]> */
    private array $attributes = [];

    /** @var int */
    private int $issueInstantOffset = 0;
    /** @var int */
    private int $notBeforeOffset = -60;
    /** @var int */
    private int $notOnOrAfterOffset = 300;
    /** @var string */
    private string $statusCode = self::STATUS_SUCCESS;
    /** @var bool */
    private bool $signAssertion = true;
    /** @var bool */
    private bool $signResponse = false;
    /** @var string */
    private string $signingKey = KeyMaterial::IDP;
    /** @var string */
    private string $signatureAlgorithm = XMLSecurityKey::RSA_SHA256;
    /** @var string */
    private string $digestAlgorithm = XMLSecurityDSig::SHA256;
    /** @var string|null */
    private ?string $encryptToCert = null;
    /** @var string */
    private string $keyTransport = XMLSecurityKey::RSA_OAEP_MGF1P;

    /**
     * @var callable|null
     */
    private $tamper = null;

    /**
     * @var callable|null
     */
    private $beforeSign = null;

    /**
     * @param int|null $now
     */
    public function __construct(private ?int $now = null)
    {
        $this->assertionId = self::randomId();
        $this->sessionIndex = self::randomId();
    }

    /**
     * Start a builder.
     *
     * @param int|null $now
     * @return self
     */
    public static function create(?int $now = null): self
    {
        return new self($now);
    }

    /**
     * Set the issuer of both the response and the assertion.
     *
     * @param string $issuer
     * @return self
     */
    public function issuer(string $issuer): self
    {
        $this->issuer = $issuer;
        return $this;
    }

    /**
     * Set the audience restriction.
     *
     * @param string $audience
     * @return self
     */
    public function audience(string $audience): self
    {
        $this->audience = $audience;
        return $this;
    }

    /**
     * Set the response `Destination`.
     *
     * @param string $destination
     * @return self
     */
    public function destination(string $destination): self
    {
        $this->destination = $destination;
        return $this;
    }

    /**
     * Set the subject confirmation `Recipient`.
     *
     * @param string $recipient
     * @return self
     */
    public function recipient(string $recipient): self
    {
        $this->recipient = $recipient;
        return $this;
    }

    /**
     * Set `InResponseTo` on the response and subject confirmation (null = unsolicited).
     *
     * @param string|null $requestId
     * @return self
     */
    public function inResponseTo(?string $requestId): self
    {
        $this->inResponseTo = $requestId;
        return $this;
    }

    /**
     * Set the NameID and its format.
     *
     * @param string $nameId
     * @param string $format
     * @return self
     */
    public function nameId(string $nameId, string $format = self::NAMEID_EMAIL): self
    {
        $this->nameId = $nameId;
        $this->nameIdFormat = $format;
        return $this;
    }

    /**
     * Set the assertion ID.
     *
     * @param string $assertionId
     * @return self
     */
    public function assertionId(string $assertionId): self
    {
        $this->assertionId = $assertionId;
        return $this;
    }

    /**
     * Add an attribute (multi-value).
     *
     * @param string $name
     * @param string ...$values
     * @return self
     */
    public function attribute(string $name, string ...$values): self
    {
        $this->attributes[$name] = $values;
        return $this;
    }

    /**
     * Set the IssueInstant offset in seconds from now (also used for AuthnInstant).
     *
     * @param int $seconds
     * @return self
     */
    public function issueInstantOffset(int $seconds): self
    {
        $this->issueInstantOffset = $seconds;
        return $this;
    }

    /**
     * Set the Conditions NotBefore offset in seconds from now.
     *
     * @param int $seconds
     * @return self
     */
    public function notBeforeOffset(int $seconds): self
    {
        $this->notBeforeOffset = $seconds;
        return $this;
    }

    /**
     * Set the Conditions / SubjectConfirmationData NotOnOrAfter offset in seconds from now.
     *
     * @param int $seconds
     * @return self
     */
    public function notOnOrAfterOffset(int $seconds): self
    {
        $this->notOnOrAfterOffset = $seconds;
        return $this;
    }

    /**
     * Set the top-level status code.
     *
     * @param string $statusCode
     * @return self
     */
    public function status(string $statusCode): self
    {
        $this->statusCode = $statusCode;
        return $this;
    }

    /**
     * Toggle the assertion signature (on by default).
     *
     * @param bool $sign
     * @return self
     */
    public function signAssertion(bool $sign = true): self
    {
        $this->signAssertion = $sign;
        return $this;
    }

    /**
     * Toggle the response signature (off by default).
     *
     * @param bool $sign
     * @return self
     */
    public function signResponse(bool $sign = true): self
    {
        $this->signResponse = $sign;
        return $this;
    }

    /**
     * Sign with the named {@see KeyMaterial} pair.
     *
     * @param string $keyName
     * @return self
     */
    public function signWith(string $keyName): self
    {
        $this->signingKey = $keyName;
        return $this;
    }

    /**
     * Set the signature and digest algorithms (xmlseclibs URIs).
     *
     * @param string $signatureAlgorithm
     * @param string $digestAlgorithm
     * @return self
     */
    public function algorithms(string $signatureAlgorithm, string $digestAlgorithm): self
    {
        $this->signatureAlgorithm = $signatureAlgorithm;
        $this->digestAlgorithm = $digestAlgorithm;
        return $this;
    }

    /**
     * Encrypt the (signed) assertion to the named certificate.
     *
     * @param string $certName
     * @param string $keyTransport
     * @return self
     */
    public function encryptTo(string $certName, string $keyTransport = XMLSecurityKey::RSA_OAEP_MGF1P): self
    {
        $this->encryptToCert = $certName;
        $this->keyTransport = $keyTransport;
        return $this;
    }

    /**
     * Modify the final document after signing/encryption: `fn(\DOMDocument $doc): void`.
     *
     * @param callable $tamper
     * @return self
     */
    public function tamper(callable $tamper): self
    {
        $this->tamper = $tamper;
        return $this;
    }

    /**
     * Modify the unsigned document before signing: `fn(\DOMDocument $doc): void`.
     *
     * @param callable $edit
     * @return self
     */
    public function beforeSign(callable $edit): self
    {
        $this->beforeSign = $edit;
        return $this;
    }

    /**
     * Build the base64 `SAMLResponse` POST value.
     *
     * @return string
     */
    public function build(): string
    {
        $doc = new \DOMDocument();
        $doc->loadXML($this->responseXml());
        $response = $doc->documentElement;
        $assertion = $doc->getElementsByTagNameNS(self::NS_SAML, 'Assertion')->item(0);
        if ($this->beforeSign !== null) {
            ($this->beforeSign)($doc);
        }

        if ($this->signAssertion) {
            $this->sign($assertion);
        }
        if ($this->encryptToCert !== null) {
            $this->encrypt($assertion);
        }
        if ($this->signResponse) {
            $this->sign($response);
        }
        if ($this->tamper !== null) {
            ($this->tamper)($doc);
        }
        return base64_encode($doc->saveXML());
    }

    /**
     * Enveloped exclusive-C14N signature inserted right after the element's `saml:Issuer`.
     *
     * @param \DOMElement $element
     * @return void
     */
    private function sign(\DOMElement $element): void
    {
        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference(
            $element,
            $this->digestAlgorithm,
            ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
            ['id_name' => 'ID', 'overwrite' => false]
        );
        $key = new XMLSecurityKey($this->signatureAlgorithm, ['type' => 'private']);
        $key->loadKey(KeyMaterial::privateKey($this->signingKey));
        $dsig->sign($key);
        $dsig->add509Cert(KeyMaterial::certificate($this->signingKey));

        $issuer = $element->getElementsByTagNameNS(self::NS_SAML, 'Issuer')->item(0);
        $dsig->insertSignature($element, $issuer->nextSibling);
    }

    /**
     * Replace the assertion with `saml:EncryptedAssertion` (AES-256-CBC, key wrapped to the cert).
     *
     * @param \DOMElement $assertion
     * @return void
     */
    private function encrypt(\DOMElement $assertion): void
    {
        $symmetricKey = new XMLSecurityKey(XMLSecurityKey::AES256_CBC);
        $symmetricKey->generateSessionKey();
        $transportKey = new XMLSecurityKey($this->keyTransport, ['type' => 'public']);
        $transportKey->loadKey(KeyMaterial::certificate((string)$this->encryptToCert), false, true);

        $enc = new XMLSecEnc();
        $enc->setNode($assertion);
        $enc->type = XMLSecEnc::Element;
        $enc->encryptKey($transportKey, $symmetricKey);
        $encryptedData = $enc->encryptNode($symmetricKey, false);

        $doc = $assertion->ownerDocument;
        $wrapper = $doc->createElementNS(self::NS_SAML, 'saml:EncryptedAssertion');
        $wrapper->appendChild($doc->importNode($encryptedData, true));
        $assertion->parentNode->replaceChild($wrapper, $assertion);
    }

    /**
     * Unsigned response XML; namespaces declared on the assertion so it serializes standalone.
     *
     * @return string
     */
    private function responseXml(): string
    {
        $now = $this->now ?? time();
        $issueInstant = self::instant($now + $this->issueInstantOffset);
        $notBefore = self::instant($now + $this->notBeforeOffset);
        $notOnOrAfter = self::instant($now + $this->notOnOrAfterOffset);
        $inResponseTo = $this->inResponseTo === null ? '' : ' InResponseTo="' . self::e($this->inResponseTo) . '"';

        $attributes = '';
        foreach ($this->attributes as $name => $values) {
            $attributes .= '<saml:Attribute Name="' . self::e($name) . '"'
                . ' NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified">';
            foreach ($values as $value) {
                $attributes .= '<saml:AttributeValue xsi:type="xs:string">' . self::e($value)
                    . '</saml:AttributeValue>';
            }
            $attributes .= '</saml:Attribute>';
        }
        $attributeStatement = $attributes === '' ? '' : '<saml:AttributeStatement>' . $attributes
            . '</saml:AttributeStatement>';

        return '<samlp:Response xmlns:samlp="' . self::NS_SAMLP . '" xmlns:saml="' . self::NS_SAML . '"'
            . ' ID="' . self::randomId() . '" Version="2.0" IssueInstant="' . $issueInstant . '"'
            . ' Destination="' . self::e($this->destination) . '"' . $inResponseTo . '>'
            . '<saml:Issuer>' . self::e($this->issuer) . '</saml:Issuer>'
            . '<samlp:Status><samlp:StatusCode Value="' . self::e($this->statusCode) . '"/></samlp:Status>'
            . '<saml:Assertion xmlns:saml="' . self::NS_SAML . '"'
            . ' xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
            . ' ID="' . self::e($this->assertionId) . '" Version="2.0" IssueInstant="' . $issueInstant . '">'
            . '<saml:Issuer>' . self::e($this->issuer) . '</saml:Issuer>'
            . '<saml:Subject>'
            . '<saml:NameID Format="' . self::e($this->nameIdFormat) . '">' . self::e($this->nameId) . '</saml:NameID>'
            . '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            . '<saml:SubjectConfirmationData NotOnOrAfter="' . $notOnOrAfter . '"'
            . ' Recipient="' . self::e($this->recipient) . '"' . $inResponseTo . '/>'
            . '</saml:SubjectConfirmation>'
            . '</saml:Subject>'
            . '<saml:Conditions NotBefore="' . $notBefore . '" NotOnOrAfter="' . $notOnOrAfter . '">'
            . '<saml:AudienceRestriction><saml:Audience>' . self::e($this->audience) . '</saml:Audience>'
            . '</saml:AudienceRestriction>'
            . '</saml:Conditions>'
            . '<saml:AuthnStatement AuthnInstant="' . $issueInstant . '"'
            . ' SessionIndex="' . self::e($this->sessionIndex) . '">'
            . '<saml:AuthnContext><saml:AuthnContextClassRef>'
            . 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'
            . '</saml:AuthnContextClassRef></saml:AuthnContext>'
            . '</saml:AuthnStatement>'
            . $attributeStatement
            . '</saml:Assertion>'
            . '</samlp:Response>';
    }

    /**
     * SAML `xs:dateTime` in UTC.
     *
     * @param int $timestamp
     * @return string
     */
    private static function instant(int $timestamp): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $timestamp);
    }

    /**
     * Escape an XML attribute/text value.
     *
     * @param string $value
     * @return string
     */
    private static function e(string $value): string
    {
        return htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }

    /**
     * NCName-safe random ID.
     *
     * @return string
     */
    private static function randomId(): string
    {
        return '_' . bin2hex(random_bytes(16));
    }
}
