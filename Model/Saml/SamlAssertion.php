<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

/**
 * Immutable validated SAML assertion.
 */
class SamlAssertion
{
    /**
     * @param string $issuer IdP entity ID
     * @param string $nameId
     * @param string|null $nameIdFormat
     * @param string|null $sessionIndex
     * @param array<string,string[]> $attributes
     * @param string $assertionId
     * @param int $notOnOrAfter bearer SubjectConfirmationData NotOnOrAfter (unix time)
     * @param int $issueInstant assertion IssueInstant (unix time)
     * @param string|null $inResponseTo null for unsolicited responses
     */
    public function __construct(
        private readonly string $issuer,
        private readonly string $nameId,
        private readonly ?string $nameIdFormat,
        private readonly ?string $sessionIndex,
        private readonly array $attributes,
        private readonly string $assertionId,
        private readonly int $notOnOrAfter,
        private readonly int $issueInstant,
        private readonly ?string $inResponseTo = null
    ) {
    }

    /**
     * Get the IdP entity ID.
     */
    public function getIssuer(): string
    {
        return $this->issuer;
    }

    /**
     * Get the NameID value.
     */
    public function getNameId(): string
    {
        return $this->nameId;
    }

    /**
     * Get the NameID format, if sent.
     */
    public function getNameIdFormat(): ?string
    {
        return $this->nameIdFormat;
    }

    /**
     * Get the AuthnStatement SessionIndex, if sent.
     */
    public function getSessionIndex(): ?string
    {
        return $this->sessionIndex;
    }

    /**
     * Get the attributes by name, each with all its values.
     *
     * @return array<string,string[]>
     */
    public function getAttributes(): array
    {
        return $this->attributes;
    }

    /**
     * Get the assertion ID.
     */
    public function getAssertionId(): string
    {
        return $this->assertionId;
    }

    /**
     * Get the bearer confirmation NotOnOrAfter (unix time).
     */
    public function getNotOnOrAfter(): int
    {
        return $this->notOnOrAfter;
    }

    /**
     * Get the assertion IssueInstant (unix time).
     */
    public function getIssueInstant(): int
    {
        return $this->issueInstant;
    }

    /**
     * Get the AuthnRequest ID this assertion answers; null when unsolicited.
     */
    public function getInResponseTo(): ?string
    {
        return $this->inResponseTo;
    }
}
