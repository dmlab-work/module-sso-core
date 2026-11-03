<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Model\Mapping\MappingEngine;
use DmLab\SsoCore\Model\Saml\AttributeMap;
use DmLab\SsoCore\Model\Saml\SamlAssertion;
use DmLab\SsoCore\Model\Saml\SamlIdentityFactory;
use PHPUnit\Framework\TestCase;

class SamlIdentityFactoryTest extends TestCase
{
    private const ISSUER = 'https://idp.example.test/realms/acme';

    /**
     * @var SamlIdentityFactory
     */
    private SamlIdentityFactory $factory;

    protected function setUp(): void
    {
        $this->factory = new SamlIdentityFactory();
    }

    /**
     * @param array<string,string[]> $attributes
     */
    private function assertion(array $attributes, string $nameId = 'user-1'): SamlAssertion
    {
        return new SamlAssertion(
            self::ISSUER,
            $nameId,
            'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
            '_session',
            $attributes,
            '_assertion',
            time() + 300,
            time()
        );
    }

    public function testKeycloakShape(): void
    {
        $identity = $this->factory->create(
            $this->assertion([
                'urn:oid:1.2.840.113549.1.9.1' => ['jane@example.com'],
                'urn:oid:2.5.4.42' => ['Jane'],
                'urn:oid:2.5.4.4' => ['Doe'],
                'groups' => ['/admins', '/editors'],
            ]),
            new AttributeMap()
        );

        self::assertSame('user-1', $identity->getSubjectId());
        self::assertSame(self::ISSUER, $identity->getIssuer());
        self::assertSame('jane@example.com', $identity->getEmail());
        self::assertSame('Jane Doe', $identity->getName());
        self::assertSame(['/admins', '/editors'], $identity->getGroups());
        self::assertFalse($identity->isEmailVerified());
        self::assertFalse($identity->hasDistributedGroups());
    }

    public function testEntraShape(): void
    {
        $identity = $this->factory->create(
            $this->assertion([
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name' => ['jane@contoso.com'],
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress' => ['jane@contoso.com'],
                'http://schemas.microsoft.com/identity/claims/displayname' => ['Jane Doe'],
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname' => ['J'],
                'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups' => [
                    '5f1c-guid-a',
                    '5f1c-guid-b',
                ],
            ]),
            new AttributeMap()
        );

        self::assertSame('jane@contoso.com', $identity->getEmail());
        self::assertSame('Jane Doe', $identity->getName());
        self::assertSame(['5f1c-guid-a', '5f1c-guid-b'], $identity->getGroups());
    }

    public function testAdfsShape(): void
    {
        $identity = $this->factory->create(
            $this->assertion([
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress' => ['jane@corp.local'],
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname' => ['Jane'],
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname' => ['Doe'],
                'http://schemas.microsoft.com/ws/2008/06/identity/claims/role' => ['Domain Admins', 'Staff'],
            ]),
            new AttributeMap()
        );

        self::assertSame('jane@corp.local', $identity->getEmail());
        self::assertSame('Jane Doe', $identity->getName());
        self::assertSame(['Domain Admins', 'Staff'], $identity->getGroups());
    }

    public function testOktaShape(): void
    {
        $identity = $this->factory->create(
            $this->assertion(
                [
                    'email' => ['jane@example.com'],
                    'firstName' => ['Jane'],
                    'lastName' => ['Doe'],
                    'groups' => ['Everyone', 'Magento Admins'],
                ],
                'jane@example.com'
            ),
            new AttributeMap()
        );

        self::assertSame('jane@example.com', $identity->getSubjectId());
        self::assertSame('Jane Doe', $identity->getName());
        self::assertSame(['Everyone', 'Magento Admins'], $identity->getGroups());
    }

    public function testFirstCandidateWinsOverLaterOnes(): void
    {
        $identity = $this->factory->create(
            $this->assertion([
                'mail' => ['second@example.com'],
                'email' => ['first@example.com'],
                'memberOf' => ['cn=b'],
                'groups' => ['a'],
            ]),
            new AttributeMap()
        );

        self::assertSame('first@example.com', $identity->getEmail());
        self::assertSame(['a'], $identity->getGroups());
    }

    public function testDisplayNameWinsOverGivenAndSurname(): void
    {
        $identity = $this->factory->create(
            $this->assertion(['displayName' => ['Jane D.'], 'givenName' => ['Jane'], 'surname' => ['Doe']]),
            new AttributeMap()
        );

        self::assertSame('Jane D.', $identity->getName());
    }

    public function testGivenNameOnlyFallback(): void
    {
        $identity = $this->factory->create($this->assertion(['givenName' => ['Jane']]), new AttributeMap());

        self::assertSame('Jane', $identity->getName());
    }

    public function testNoAttributesYieldsNulls(): void
    {
        $identity = $this->factory->create($this->assertion([]), new AttributeMap());

        self::assertNull($identity->getEmail());
        self::assertNull($identity->getName());
        self::assertSame([], $identity->getGroups());
    }

    public function testMultiValuedEmailTakesTheFirst(): void
    {
        $identity = $this->factory->create(
            $this->assertion(['email' => ['', 'jane@example.com', 'alias@example.com']]),
            new AttributeMap()
        );

        self::assertSame('jane@example.com', $identity->getEmail());
    }

    public function testEmptyCandidateFallsThroughToNext(): void
    {
        $identity = $this->factory->create(
            $this->assertion(['email' => [' '], 'mail' => ['jane@example.com']]),
            new AttributeMap()
        );

        self::assertSame('jane@example.com', $identity->getEmail());
    }

    public function testGroupsAreDeduplicatedStrings(): void
    {
        $identity = $this->factory->create(
            $this->assertion(['groups' => ['5', 'admins', '5', '', 'admins']]),
            new AttributeMap()
        );

        self::assertSame(['5', 'admins'], $identity->getGroups());
    }

    public function testTrustEmail(): void
    {
        $assertion = $this->assertion(['email' => ['jane@example.com']]);

        self::assertFalse($this->factory->create($assertion, new AttributeMap())->isEmailVerified());
        self::assertTrue(
            $this->factory->create($assertion, new AttributeMap(trustEmail: true))->isEmailVerified()
        );
    }

    public function testTrustEmailWithoutEmailIsNotVerified(): void
    {
        $identity = $this->factory->create($this->assertion([]), new AttributeMap(trustEmail: true));

        self::assertFalse($identity->isEmailVerified());
    }

    public function testSubjectAttribute(): void
    {
        $identity = $this->factory->create(
            $this->assertion(['objectidentifier' => ['oid-123']], 'transient-ish'),
            new AttributeMap(subjectAttribute: 'objectidentifier')
        );

        self::assertSame('oid-123', $identity->getSubjectId());
    }

    public function testMissingSubjectAttributeThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->factory->create($this->assertion([]), new AttributeMap(subjectAttribute: 'objectidentifier'));
    }

    public function testMultiValuedSubjectAttributeThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->factory->create(
            $this->assertion(['uid' => ['a', 'b']]),
            new AttributeMap(subjectAttribute: 'uid')
        );
    }

    public function testEmptyNameIdThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->factory->create($this->assertion([], ' '), new AttributeMap());
    }

    public function testGroupsOverageFlag(): void
    {
        $identity = $this->factory->create(
            $this->assertion([
                SamlIdentityFactory::GROUPS_OVERAGE_ATTRIBUTE => [
                    'https://graph.windows.net/tenant/users/oid/getMemberObjects',
                ],
            ]),
            new AttributeMap()
        );

        self::assertTrue($identity->hasDistributedGroups());
        self::assertSame([], $identity->getGroups());
    }

    public function testCustomCandidates(): void
    {
        $identity = $this->factory->create(
            $this->assertion(['Email' => ['jane@example.com'], 'roles' => ['r1']]),
            new AttributeMap(email: ['Email'], groups: ['roles'])
        );

        self::assertSame('jane@example.com', $identity->getEmail());
        self::assertSame(['r1'], $identity->getGroups());
    }

    public function testGroupsFeedMappingEngineInRuleOrder(): void
    {
        $identity = $this->factory->create(
            $this->assertion(['groups' => ['Staff', 'Magento Admins', 'Editors']]),
            new AttributeMap()
        );

        $roles = (new MappingEngine())->resolve(
            $identity->getGroups(),
            ['Magento Admins' => '1', 'Editors' => '7', 'Staff' => '9'],
            '2'
        );

        self::assertSame(['1', '7', '9'], $roles);
    }
}
