<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Settings;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * The only place that builds onelogin/php-saml settings; security flags are fixed here.
 */
class SettingsFactory
{
    /**
     * Settings array for {@see \OneLogin\Saml2\Auth}.
     *
     * @param SpConfig $sp
     * @param IdpMetadata $idp
     * @return array<string,mixed>
     */
    public function toArray(SpConfig $sp, IdpMetadata $idp): array
    {
        return $this->spArray($sp) + [
            'idp' => [
                'entityId' => $idp->getEntityId(),
                'singleSignOnService' => [
                    'url' => $idp->getSsoUrl(),
                    'binding' => Constants::BINDING_HTTP_REDIRECT,
                ],
                'x509certMulti' => ['signing' => $idp->getSigningCertificates()],
            ],
        ];
    }

    /**
     * Library settings for {@see \OneLogin\Saml2\Response}.
     *
     * @param SpConfig $sp
     * @param IdpMetadata $idp
     * @throws \OneLogin\Saml2\Error
     */
    public function create(SpConfig $sp, IdpMetadata $idp): Settings
    {
        return new Settings($this->toArray($sp, $idp));
    }

    /**
     * SP-only library settings (no IdP validation), for SP metadata.
     *
     * @param SpConfig $sp
     * @throws \OneLogin\Saml2\Error
     */
    public function createForSp(SpConfig $sp): Settings
    {
        return new Settings($this->spArray($sp), true);
    }

    /**
     * Strict mode, SP section and security flags.
     *
     * @param SpConfig $sp
     * @return array<string,mixed>
     */
    private function spArray(SpConfig $sp): array
    {
        $spSettings = [
            'entityId' => $sp->getEntityId(),
            'assertionConsumerService' => [
                'url' => $sp->getAcsUrl(),
                'binding' => Constants::BINDING_HTTP_POST,
            ],
            'NameIDFormat' => $sp->getNameIdFormat(),
        ];
        if ($sp->getCertificate() !== null && $sp->getPrivateKey() !== null) {
            $spSettings['x509cert'] = $sp->getCertificate();
            $spSettings['privateKey'] = $sp->getPrivateKey();
        }

        return [
            'strict' => true,
            'debug' => false,
            'sp' => $spSettings,
            'security' => [
                'wantAssertionsSigned' => true,
                'wantMessagesSigned' => $sp->wantMessagesSigned(),
                'wantAssertionsEncrypted' => $sp->requireEncryptedAssertions(),
                'authnRequestsSigned' => $sp->signAuthnRequests(),
                'wantNameId' => true,
                'destinationStrictlyMatches' => true,
                'rejectUnsolicitedResponsesWithInResponseTo' => true,
                // A forced password context breaks ADFS integrated auth and Entra MFA.
                'requestedAuthnContext' => false,
                'signatureAlgorithm' => XMLSecurityKey::RSA_SHA256,
                'digestAlgorithm' => 'http://www.w3.org/2001/04/xmlenc#sha256',
                'wantXMLValidation' => true,
            ],
        ];
    }
}
