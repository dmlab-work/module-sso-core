<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;
use DmLab\SsoCore\Api\SamlReplayGuardInterface;
use DmLab\SsoCore\Exception\SamlResponseException;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Response;
use OneLogin\Saml2\Settings;
use OneLogin\Saml2\Utils;
use OneLogin\Saml2\ValidationError;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Validates an HTTP-POST `SAMLResponse`: our pre/post checks around onelogin/php-saml, then the replay guard.
 */
class ResponseValidator
{
    public const REASON_INVALID_RESPONSE = 'invalid_response';

    private const NS_DS = 'http://www.w3.org/2000/09/xmldsig#';

    private const ALLOWED_KEY_TRANSPORTS = [
        'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p',
        'http://www.w3.org/2009/xmlenc11#rsa-oaep',
    ];

    private const ALLOWED_DATA_ENCRYPTIONS = [
        'http://www.w3.org/2001/04/xmlenc#aes128-cbc',
        'http://www.w3.org/2001/04/xmlenc#aes192-cbc',
        'http://www.w3.org/2001/04/xmlenc#aes256-cbc',
        'http://www.w3.org/2009/xmlenc11#aes128-gcm',
        'http://www.w3.org/2009/xmlenc11#aes192-gcm',
        'http://www.w3.org/2009/xmlenc11#aes256-gcm',
    ];

    private const ALLOWED_SIGNATURE_METHODS = [
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
    ];

    private const ALLOWED_DIGEST_METHODS = [
        'http://www.w3.org/2001/04/xmlenc#sha256',
        'http://www.w3.org/2001/04/xmldsig-more#sha384',
        'http://www.w3.org/2001/04/xmlenc#sha512',
    ];

    /**
     * Library validation error code → stable reason.
     */
    private const LIBRARY_REASONS = [
        ValidationError::WRONG_NUMBER_OF_ASSERTIONS => 'wrong_assertion_count',
        ValidationError::WRONG_SIGNED_ELEMENT => 'invalid_signature',
        ValidationError::ID_NOT_FOUND_IN_SIGNED_ELEMENT => 'invalid_signature',
        ValidationError::DUPLICATED_ID_IN_SIGNED_ELEMENTS => 'invalid_signature',
        ValidationError::INVALID_SIGNED_ELEMENT => 'invalid_signature',
        ValidationError::DUPLICATED_REFERENCE_IN_SIGNED_ELEMENTS => 'invalid_signature',
        ValidationError::UNEXPECTED_SIGNED_ELEMENTS => 'invalid_signature',
        ValidationError::WRONG_NUMBER_OF_SIGNATURES_IN_RESPONSE => 'invalid_signature',
        ValidationError::WRONG_NUMBER_OF_SIGNATURES_IN_ASSERTION => 'invalid_signature',
        ValidationError::UNEXPECTED_REFERENCE => 'invalid_signature',
        ValidationError::INVALID_SIGNATURE => 'invalid_signature',
        ValidationError::INVALID_XML_FORMAT => 'invalid_xml',
        ValidationError::WRONG_INRESPONSETO => 'wrong_in_response_to',
        ValidationError::NO_ENCRYPTED_ASSERTION => 'encryption_required',
        ValidationError::MISSING_CONDITIONS => 'missing_conditions',
        ValidationError::ASSERTION_TOO_EARLY => 'not_yet_valid',
        ValidationError::ASSERTION_EXPIRED => 'expired',
        ValidationError::SESSION_EXPIRED => 'expired',
        ValidationError::RESPONSE_EXPIRED => 'expired',
        ValidationError::WRONG_DESTINATION => 'wrong_destination',
        ValidationError::EMPTY_DESTINATION => 'wrong_destination',
        ValidationError::WRONG_AUDIENCE => 'wrong_audience',
        ValidationError::ISSUER_MULTIPLE_IN_RESPONSE => 'wrong_issuer',
        ValidationError::ISSUER_NOT_FOUND_IN_ASSERTION => 'wrong_issuer',
        ValidationError::WRONG_ISSUER => 'wrong_issuer',
        ValidationError::WRONG_SUBJECTCONFIRMATION => 'invalid_subject_confirmation',
        ValidationError::NO_SIGNED_MESSAGE => 'unsigned_message',
        ValidationError::NO_SIGNED_ASSERTION => 'unsigned_assertion',
        ValidationError::NO_SIGNATURE_FOUND => 'missing_signature',
        ValidationError::NO_NAMEID => 'missing_name_id',
        ValidationError::EMPTY_NAMEID => 'missing_name_id',
        ValidationError::DUPLICATED_ATTRIBUTE_NAME_FOUND => 'duplicate_attribute',
    ];

    /**
     * @param SettingsFactory $settingsFactory
     * @param SamlReplayGuardInterface $replayGuard
     * @param int $maxAssertionAge seconds since IssueInstant
     * @param int $clockSkew seconds; the library's drift is fixed at the same value
     */
    public function __construct(
        private readonly SettingsFactory $settingsFactory,
        private readonly SamlReplayGuardInterface $replayGuard,
        private readonly int $maxAssertionAge = 600,
        private readonly int $clockSkew = Constants::ALLOWED_CLOCK_DRIFT
    ) {
    }

    /**
     * Validate the response and record the assertion as used.
     *
     * @param string $samlResponse base64 `SAMLResponse` POST value
     * @param SpConfig $sp
     * @param IdpMetadata $idp
     * @param SamlRequestStateInterface|null $state consumed request state; null = unsolicited
     * @param int|null $now
     * @return SamlAssertion
     * @throws SamlResponseException
     */
    public function validate(
        string $samlResponse,
        SpConfig $sp,
        IdpMetadata $idp,
        ?SamlRequestStateInterface $state,
        ?int $now = null
    ): SamlAssertion {
        $now ??= time();
        if ($state !== null && $state->getIdpEntityId() !== $idp->getEntityId()) {
            throw new SamlResponseException('state_idp_mismatch', sprintf(
                'SAML request state belongs to IdP "%s", not "%s".',
                $state->getIdpEntityId(),
                $idp->getEntityId()
            ));
        }

        $document = $this->decode($samlResponse);
        $this->assertEncryptionMethods($document);
        $root = $document->documentElement;
        if ($state === null) {
            $this->assertUnsolicitedAllowed($sp, $root->hasAttribute('InResponseTo'));
        }

        $response = $this->validateWithLibrary($samlResponse, $sp, $idp, $state, $document);
        $xml = $response->getXMLDocument();
        $this->assertAlgorithms($xml);
        $assertion = $this->extract($response, $xml, $sp, $idp, $state?->getRequestId());
        $this->assertIssueInstant($assertion->getIssueInstant(), $now);

        $this->replayGuard->assertFirstUse(
            $assertion->getIssuer(),
            $assertion->getAssertionId(),
            max($assertion->getNotOnOrAfter(), $assertion->getIssueInstant() + $this->maxAssertionAge)
            + $this->clockSkew
        );

        return $assertion;
    }

    /**
     * Base64 + XML decode without DOCTYPE; libxml warnings never reach the error handler.
     *
     * @param string $samlResponse
     * @return \DOMDocument
     * @throws SamlResponseException
     */
    private function decode(string $samlResponse): \DOMDocument
    {
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        $xml = base64_decode((string)preg_replace('/\s+/', '', $samlResponse), true);
        if ($xml === false || $xml === '') {
            throw new SamlResponseException('invalid_encoding', 'SAMLResponse is not valid base64.');
        }

        $previous = libxml_use_internal_errors(true);
        try {
            $document = Utils::loadXML(new \DOMDocument(), $xml);
        } catch (\Exception $e) {
            throw new SamlResponseException('doctype_forbidden', $e->getMessage(), $e);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
        if ($document === false || $document->documentElement === null) {
            throw new SamlResponseException('invalid_xml', 'SAMLResponse is not well-formed XML.');
        }
        return $document;
    }

    /**
     * Allow-list every encryption method before the library touches the SP private key.
     *
     * Namespace-agnostic (xmlseclibs' own prefixes can be rebound): a method inside an `EncryptedKey` must be
     * RSA-OAEP, any other must be AES.
     *
     * @param \DOMDocument $document
     * @return void
     * @throws SamlResponseException
     */
    private function assertEncryptionMethods(\DOMDocument $document): void
    {
        $xpath = $this->xpath($document);
        foreach ($xpath->query('//*[local-name()="EncryptedKey"]') as $encryptedKey) {
            if ($xpath->query('.//*[local-name()="EncryptionMethod"]', $encryptedKey)->length === 0) {
                throw new SamlResponseException('weak_key_transport', 'SAML EncryptedKey has no EncryptionMethod.');
            }
        }
        foreach ($xpath->query('//*[local-name()="EncryptionMethod"]') as $method) {
            $algorithm = $method->getAttribute('Algorithm');
            if ($xpath->query('ancestor::*[local-name()="EncryptedKey"]', $method)->length > 0) {
                if (!in_array($algorithm, self::ALLOWED_KEY_TRANSPORTS, true)) {
                    throw new SamlResponseException(
                        'weak_key_transport',
                        sprintf('SAML key transport "%s" is not allowed.', $algorithm)
                    );
                }
            } elseif (!in_array($algorithm, self::ALLOWED_DATA_ENCRYPTIONS, true)) {
                throw new SamlResponseException(
                    'weak_data_encryption',
                    sprintf('SAML data encryption "%s" is not allowed.', $algorithm)
                );
            }
        }
    }

    /**
     * Decrypt the assertion the library will decrypt and reject encryption nested inside it.
     *
     * The library decrypts an `EncryptedID` inside the assertion in its constructor, out of reach of the outer
     * method check; allowing no nested encryption keeps every private-key operation behind that check.
     *
     * @param \DOMDocument $document
     * @param Settings $settings
     * @return void
     * @throws SamlResponseException
     */
    private function assertNoNestedEncryption(\DOMDocument $document, Settings $settings): void
    {
        $pem = (string)$settings->getSPkey();
        $encryptedData = (new XMLSecEnc())->locateEncryptedData($document);
        if ($pem === '' || !$encryptedData instanceof \DOMElement
            || $document->getElementsByTagName('EncryptedAssertion')->length === 0
        ) {
            return;
        }

        try {
            $enc = new XMLSecEnc();
            $enc->setNode($encryptedData);
            $symmetric = $enc->locateKey();
            if ($symmetric === null) {
                throw new \RuntimeException('SAML encrypted assertion has no usable EncryptionMethod.');
            }
            $transport = $enc->locateKeyInfo($symmetric);
            if ($transport === null || !$transport->isEncrypted) {
                throw new \RuntimeException('SAML encrypted assertion carries no EncryptedKey.');
            }
            $key = new XMLSecurityKey($transport->getAlgorithm(), ['type' => 'private']);
            $key->loadKey($pem);
            $decrypted = Utils::decryptElement($encryptedData, $key, false);
        } catch (\Exception $e) {
            throw new SamlResponseException('decryption_failed', $e->getMessage(), $e);
        }

        $nested = $this->xpath($decrypted->ownerDocument)
            ->query('//*[local-name()="EncryptedData" or local-name()="EncryptedKey"]');
        if ($nested->length > 0) {
            throw new SamlResponseException(
                'nested_encryption',
                'SAML encrypted assertion must not contain further encrypted elements.'
            );
        }
    }

    /**
     * Unsolicited responses only behind the switch, and never answering a request.
     *
     * @param SpConfig $sp
     * @param bool $hasInResponseTo
     * @return void
     * @throws SamlResponseException
     */
    private function assertUnsolicitedAllowed(SpConfig $sp, bool $hasInResponseTo): void
    {
        if (!$sp->allowIdpInitiated()) {
            throw new SamlResponseException(
                'unsolicited_response',
                'Unsolicited SAML response rejected: IdP-initiated login is disabled.'
            );
        }
        if ($hasInResponseTo) {
            throw new SamlResponseException(
                'unsolicited_in_response_to',
                'Unsolicited SAML response carries InResponseTo but no request state matched.'
            );
        }
    }

    /**
     * Run onelogin validation with its static URL state scoped to the ACS URL.
     *
     * @param string $samlResponse
     * @param SpConfig $sp
     * @param IdpMetadata $idp
     * @param SamlRequestStateInterface|null $state
     * @param \DOMDocument $document pre-parsed response
     * @return Response
     * @throws SamlResponseException
     */
    private function validateWithLibrary(
        string $samlResponse,
        SpConfig $sp,
        IdpMetadata $idp,
        ?SamlRequestStateInterface $state,
        \DOMDocument $document
    ): Response {
        try {
            $settings = $this->settingsFactory->create($sp, $idp);
        } catch (\Exception $e) {
            throw new SamlResponseException('invalid_configuration', $e->getMessage(), $e);
        }

        $acs = (array)parse_url($sp->getAcsUrl()); // phpcs:ignore Magento2.Functions.DiscouragedFunction
        $path = (string)($acs['path'] ?? '') !== '' ? (string)$acs['path'] : '/';
        $origin = $acs['scheme'] . '://' . $acs['host'] . (isset($acs['port']) ? ':' . $acs['port'] : '');
        $serverKeys = ['REQUEST_URI', 'SCRIPT_NAME', 'QUERY_STRING', 'PATH_INFO'];
        // phpcs:disable Magento2.Security.Superglobal -- the library derives the current URL from $_SERVER
        $savedServer = array_intersect_key($_SERVER, array_flip($serverKeys));

        try {
            Utils::setBaseURL($origin . '/');
            // The library's base path trims slashes; with none set, current URL = origin + REQUEST_URI exactly.
            Utils::setBaseURLPath('');
            foreach ($serverKeys as $key) {
                unset($_SERVER[$key]);
            }
            $_SERVER['REQUEST_URI'] = $path;
            $_SERVER['SCRIPT_NAME'] = $path;

            $this->assertNoNestedEncryption($document, $settings);
            try {
                $response = new Response($settings, $samlResponse);
            } catch (\Exception $e) {
                $encrypted = $document->getElementsByTagNameNS(Constants::NS_SAML, 'EncryptedAssertion')->length > 0;
                throw new SamlResponseException(
                    $encrypted ? 'decryption_failed' : self::REASON_INVALID_RESPONSE,
                    $e->getMessage(),
                    $e
                );
            }
            if (!$response->isValid($state?->getRequestId())) {
                throw $this->libraryFailure($response);
            }
            return $response;
        } finally {
            Utils::setBaseURL('');
            foreach ($serverKeys as $key) {
                unset($_SERVER[$key]);
            }
            foreach ($savedServer as $key => $value) {
                $_SERVER[$key] = $value;
            }
        }
        // phpcs:enable Magento2.Security.Superglobal
    }

    /**
     * Map the library's validation error to a stable reason.
     *
     * @param Response $response
     * @return SamlResponseException
     */
    private function libraryFailure(Response $response): SamlResponseException
    {
        $error = $response->getErrorException();
        $message = 'SAML response rejected: ' . (string)$response->getError(false);
        if ($error !== null && !$error instanceof ValidationError && $this->fromXmlSecLibs($error)) {
            return new SamlResponseException('invalid_signature', $message, $error);
        }
        $code = $error instanceof ValidationError ? $error->getCode() : -1;

        if ($code === ValidationError::STATUS_CODE_IS_NOT_SUCCESS) {
            return new SamlResponseException($this->statusReason($response), $message, $error);
        }
        if ($code === ValidationError::NO_SIGNED_ASSERTION
            && $response->getXMLDocument()->getElementsByTagNameNS(self::NS_DS, 'Signature')->length === 0
        ) {
            return new SamlResponseException('missing_signature', $message, $error);
        }
        return new SamlResponseException(
            self::LIBRARY_REASONS[$code] ?? self::REASON_INVALID_RESPONSE,
            $message,
            $error
        );
    }

    /**
     * Whether xmlseclibs threw it (signature reference/digest failures are plain exceptions).
     *
     * @param \Throwable $error
     * @return bool
     */
    private function fromXmlSecLibs(\Throwable $error): bool
    {
        return str_starts_with((string)($error->getTrace()[0]['class'] ?? ''), 'RobRichards\\XMLSecLibs\\');
    }

    /**
     * `status_<code>` from the top-level StatusCode, e.g. `status_responder`.
     *
     * @param Response $response
     * @return string
     */
    private function statusReason(Response $response): string
    {
        try {
            $code = (string)(Utils::getStatus($response->document)['code'] ?? '');
        } catch (\Exception $e) {
            $code = '';
        }
        $segment = substr($code, (int)strrpos($code, ':') + 1);
        $snake = strtolower((string)preg_replace('/(?<!^)[A-Z]/', '_$0', $segment));
        return 'status_' . ($snake !== '' ? $snake : 'unknown');
    }

    /**
     * Every signature and digest method in the (decrypted) document must be in the allow-list.
     *
     * @param \DOMDocument $xml
     * @return void
     * @throws SamlResponseException
     */
    private function assertAlgorithms(\DOMDocument $xml): void
    {
        $xpath = $this->xpath($xml);
        $checks = [
            '//ds:Signature/ds:SignedInfo/ds:SignatureMethod' => self::ALLOWED_SIGNATURE_METHODS,
            '//ds:Signature/ds:SignedInfo/ds:Reference/ds:DigestMethod' => self::ALLOWED_DIGEST_METHODS,
        ];
        foreach ($checks as $query => $allowed) {
            foreach ($xpath->query($query) as $method) {
                $algorithm = $method->getAttribute('Algorithm');
                if (!in_array($algorithm, $allowed, true)) {
                    throw new SamlResponseException(
                        'weak_algorithm',
                        sprintf('SAML signature algorithm "%s" is not allowed.', $algorithm)
                    );
                }
            }
        }
    }

    /**
     * Read the single assertion into the VO, enforcing issuer, audience, subject confirmation and NameID rules.
     *
     * @param Response $response
     * @param \DOMDocument $xml
     * @param SpConfig $sp
     * @param IdpMetadata $idp
     * @param string|null $requestId null = unsolicited
     * @return SamlAssertion
     * @throws SamlResponseException
     */
    private function extract(
        Response $response,
        \DOMDocument $xml,
        SpConfig $sp,
        IdpMetadata $idp,
        ?string $requestId
    ): SamlAssertion {
        $xpath = $this->xpath($xml);
        $assertions = $xpath->query('//saml:Assertion');
        if ($assertions->length !== 1) {
            throw new SamlResponseException('wrong_assertion_count', 'SAML response must contain one assertion.');
        }
        /** @var \DOMElement $node */
        $node = $assertions->item(0);

        $issuer = trim((string)$xpath->evaluate('string(saml:Issuer)', $node));
        if ($issuer !== $idp->getEntityId()) {
            throw new SamlResponseException(
                'wrong_issuer',
                sprintf('SAML assertion issuer "%s" is not "%s".', $issuer, $idp->getEntityId())
            );
        }

        try {
            $nameId = (string)$response->getNameId();
            $nameIdFormat = $response->getNameIdFormat();
            $attributes = $response->getAttributes();
            $assertionId = (string)$response->getAssertionId();
        } catch (\Exception $e) {
            $code = $e instanceof ValidationError ? $e->getCode() : -1;
            throw new SamlResponseException(
                self::LIBRARY_REASONS[$code] ?? self::REASON_INVALID_RESPONSE,
                $e->getMessage(),
                $e
            );
        }
        if (trim($nameId) === '') {
            throw new SamlResponseException('missing_name_id', 'SAML assertion has an empty NameID.');
        }
        if ($nameIdFormat === Constants::NAMEID_TRANSIENT) {
            throw new SamlResponseException(
                'transient_name_id',
                'SAML transient NameID cannot identify a user across logins.'
            );
        }
        if ($assertionId === '') {
            throw new SamlResponseException(self::REASON_INVALID_RESPONSE, 'SAML assertion has no ID.');
        }
        $notOnOrAfter = $response->getAssertionNotOnOrAfter();
        if ($notOnOrAfter === null) {
            throw new SamlResponseException(
                'invalid_subject_confirmation',
                'SAML bearer SubjectConfirmationData has no NotOnOrAfter.'
            );
        }
        $this->assertAudience($xpath, $node, $sp->getEntityId());
        $this->assertBearerConfirmations($xpath, $node, $sp->getAcsUrl(), $requestId);

        try {
            $issueInstant = Utils::parseSAML2Time($node->getAttribute('IssueInstant'));
        } catch (\Exception $e) {
            throw new SamlResponseException(self::REASON_INVALID_RESPONSE, $e->getMessage(), $e);
        }

        $inResponseTo = $xml->documentElement->getAttribute('InResponseTo');
        if ($inResponseTo === '') {
            $inResponseTo = (string)$xpath->evaluate(
                'string(saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData/@InResponseTo)',
                $node
            );
        }

        $normalized = [];
        foreach ($attributes as $name => $values) {
            $normalized[(string)$name] = array_map('strval', array_values((array)$values));
        }
        $sessionIndex = $response->getSessionIndex();

        return new SamlAssertion(
            $issuer,
            $nameId,
            $nameIdFormat !== null ? (string)$nameIdFormat : null,
            $sessionIndex !== null ? (string)$sessionIndex : null,
            $normalized,
            $assertionId,
            (int)$notOnOrAfter,
            $issueInstant,
            $inResponseTo !== '' ? $inResponseTo : null
        );
    }

    /**
     * At least one AudienceRestriction, and every one of them names this SP.
     *
     * @param \DOMXPath $xpath
     * @param \DOMElement $assertion
     * @param string $entityId
     * @return void
     * @throws SamlResponseException
     */
    private function assertAudience(\DOMXPath $xpath, \DOMElement $assertion, string $entityId): void
    {
        $restrictions = $xpath->query('saml:Conditions/saml:AudienceRestriction', $assertion);
        if ($restrictions->length === 0) {
            throw new SamlResponseException('wrong_audience', 'SAML assertion has no AudienceRestriction.');
        }
        foreach ($restrictions as $restriction) {
            $audiences = [];
            foreach ($xpath->query('saml:Audience', $restriction) as $audience) {
                $audiences[] = trim($audience->textContent);
            }
            if (!in_array($entityId, $audiences, true)) {
                throw new SamlResponseException(
                    'wrong_audience',
                    sprintf('SAML AudienceRestriction "%s" excludes "%s".', implode(',', $audiences), $entityId)
                );
            }
        }
    }

    /**
     * Every signed bearer confirmation targets exactly this ACS URL and answers exactly this request.
     *
     * @param \DOMXPath $xpath
     * @param \DOMElement $assertion
     * @param string $acsUrl
     * @param string|null $requestId null = unsolicited: no InResponseTo allowed
     * @return void
     * @throws SamlResponseException
     */
    private function assertBearerConfirmations(
        \DOMXPath $xpath,
        \DOMElement $assertion,
        string $acsUrl,
        ?string $requestId
    ): void {
        $query = 'saml:Subject/saml:SubjectConfirmation[@Method="' . Constants::CM_BEARER . '"]'
            . '/saml:SubjectConfirmationData';
        $confirmations = $xpath->query($query, $assertion);
        if ($confirmations->length === 0) {
            throw new SamlResponseException(
                'invalid_subject_confirmation',
                'SAML assertion has no bearer SubjectConfirmationData.'
            );
        }
        foreach ($confirmations as $data) {
            $recipient = trim($data->getAttribute('Recipient'));
            if ($recipient !== $acsUrl) {
                throw new SamlResponseException(
                    'invalid_subject_confirmation',
                    sprintf('SAML bearer Recipient "%s" is not "%s".', $recipient, $acsUrl)
                );
            }
            $inResponseTo = $data->hasAttribute('InResponseTo') ? $data->getAttribute('InResponseTo') : null;
            if ($requestId === null && $inResponseTo !== null) {
                throw new SamlResponseException(
                    'unsolicited_in_response_to',
                    'Unsolicited SAML response carries InResponseTo but no request state matched.'
                );
            }
            if ($requestId !== null && $inResponseTo !== $requestId) {
                throw new SamlResponseException(
                    'wrong_in_response_to',
                    sprintf('SAML bearer InResponseTo "%s" is not "%s".', (string)$inResponseTo, $requestId)
                );
            }
        }
    }

    /**
     * IssueInstant within `maxAssertionAge` + skew in the past and skew in the future.
     *
     * @param int $issueInstant
     * @param int $now
     * @return void
     * @throws SamlResponseException
     */
    private function assertIssueInstant(int $issueInstant, int $now): void
    {
        if ($issueInstant < $now - $this->maxAssertionAge - $this->clockSkew) {
            throw new SamlResponseException(
                'assertion_too_old',
                sprintf('SAML assertion issued %ds ago (max %ds).', $now - $issueInstant, $this->maxAssertionAge)
            );
        }
        if ($issueInstant > $now + $this->clockSkew) {
            throw new SamlResponseException(
                'issued_in_future',
                sprintf('SAML assertion issued %ds in the future.', $issueInstant - $now)
            );
        }
    }

    /**
     * XPath with the SAML namespaces; prefixes declared in the document never override them.
     *
     * @param \DOMDocument $xml
     * @return \DOMXPath
     */
    private function xpath(\DOMDocument $xml): \DOMXPath
    {
        $xpath = new \DOMXPath($xml);
        $xpath->registerNodeNamespaces = false;
        $xpath->registerNamespace('samlp', Constants::NS_SAMLP);
        $xpath->registerNamespace('saml', Constants::NS_SAML);
        $xpath->registerNamespace('ds', self::NS_DS);
        return $xpath;
    }
}
