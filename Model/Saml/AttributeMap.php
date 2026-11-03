<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

/**
 * Immutable SAML attribute-name map: ordered candidate names per identity field, first present wins.
 *
 * Defaults cover Keycloak, Entra, ADFS and Okta (short names, WS-Fed claim URIs, X.500 OIDs).
 */
class AttributeMap
{
    public const DEFAULT_EMAIL = [
        'email',
        'mail',
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
        'urn:oid:0.9.2342.19200300.100.1.3',
        'urn:oid:1.2.840.113549.1.9.1',
    ];

    public const DEFAULT_NAME = [
        'displayName',
        'name',
        'http://schemas.microsoft.com/identity/claims/displayname',
        'urn:oid:2.16.840.1.113730.3.1.241',
    ];

    public const DEFAULT_GIVEN_NAME = [
        'givenName',
        'firstName',
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
        'urn:oid:2.5.4.42',
    ];

    public const DEFAULT_SURNAME = [
        'surname',
        'sn',
        'lastName',
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
        'urn:oid:2.5.4.4',
    ];

    public const DEFAULT_GROUPS = [
        'groups',
        'memberOf',
        'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
        'http://schemas.microsoft.com/ws/2008/06/identity/claims/role',
        'urn:oid:1.3.6.1.4.1.5923.1.5.1.1',
    ];

    /**
     * @param string[] $email
     * @param string[] $name
     * @param string[] $givenName name fallback, joined with the surname
     * @param string[] $surname
     * @param string[] $groups
     * @param bool $trustEmail treat the email as verified (product opts in per IdP)
     * @param string|null $subjectAttribute single-valued attribute used as subject instead of NameID
     */
    public function __construct(
        private readonly array $email = self::DEFAULT_EMAIL,
        private readonly array $name = self::DEFAULT_NAME,
        private readonly array $givenName = self::DEFAULT_GIVEN_NAME,
        private readonly array $surname = self::DEFAULT_SURNAME,
        private readonly array $groups = self::DEFAULT_GROUPS,
        private readonly bool $trustEmail = false,
        private readonly ?string $subjectAttribute = null
    ) {
    }

    /**
     * Get the email attribute candidates.
     *
     * @return string[]
     */
    public function getEmail(): array
    {
        return $this->email;
    }

    /**
     * Get the display-name attribute candidates.
     *
     * @return string[]
     */
    public function getName(): array
    {
        return $this->name;
    }

    /**
     * Get the given-name attribute candidates.
     *
     * @return string[]
     */
    public function getGivenName(): array
    {
        return $this->givenName;
    }

    /**
     * Get the surname attribute candidates.
     *
     * @return string[]
     */
    public function getSurname(): array
    {
        return $this->surname;
    }

    /**
     * Get the groups attribute candidates.
     *
     * @return string[]
     */
    public function getGroups(): array
    {
        return $this->groups;
    }

    /**
     * Whether the IdP's email is treated as verified.
     */
    public function isTrustEmail(): bool
    {
        return $this->trustEmail;
    }

    /**
     * Get the subject attribute name; null means NameID.
     */
    public function getSubjectAttribute(): ?string
    {
        return $this->subjectAttribute;
    }
}
