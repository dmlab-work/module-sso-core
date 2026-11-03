<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use DmLab\SsoCore\Api\Data\IdentityInterface;
use DmLab\SsoCore\Model\Data\Identity;

/**
 * Normalizes a validated SAML assertion into a provider-agnostic {@see Identity}.
 */
class SamlIdentityFactory
{
    /**
     * Entra groups overage: the assertion carries a Graph link instead of the full group list.
     */
    public const GROUPS_OVERAGE_ATTRIBUTE = 'http://schemas.microsoft.com/claims/groups.link';

    /**
     * Build an identity from a validated assertion.
     *
     * @param SamlAssertion $assertion
     * @param AttributeMap $map
     * @throws \InvalidArgumentException when no usable subject is present
     */
    public function create(SamlAssertion $assertion, AttributeMap $map): IdentityInterface
    {
        $attributes = $assertion->getAttributes();
        $emailMatch = $this->firstPresent($attributes, $map->getEmail());
        $email = $emailMatch[0] ?? null;

        return new Identity(
            $this->resolveSubject($assertion, $map),
            $email,
            $this->resolveName($attributes, $map),
            $this->firstPresent($attributes, $map->getGroups()),
            $email !== null && $map->isTrustEmail(),
            $assertion->getIssuer(),
            [],
            isset($attributes[self::GROUPS_OVERAGE_ATTRIBUTE])
        );
    }

    /**
     * NameID, or the configured single-valued subject attribute.
     *
     * @param SamlAssertion $assertion
     * @param AttributeMap $map
     * @throws \InvalidArgumentException
     */
    private function resolveSubject(SamlAssertion $assertion, AttributeMap $map): string
    {
        $attribute = $map->getSubjectAttribute();
        if ($attribute === null) {
            if (trim($assertion->getNameId()) === '') {
                throw new \InvalidArgumentException('SAML assertion has an empty NameID.');
            }

            return $assertion->getNameId();
        }

        $values = $this->values($assertion->getAttributes()[$attribute] ?? []);
        if (count($values) !== 1) {
            throw new \InvalidArgumentException(
                sprintf('SAML subject attribute "%s" must have exactly one non-empty value.', $attribute)
            );
        }

        return $values[0];
    }

    /**
     * Display name, else "given surname".
     *
     * @param array<string,string[]> $attributes
     * @param AttributeMap $map
     */
    private function resolveName(array $attributes, AttributeMap $map): ?string
    {
        $name = $this->firstPresent($attributes, $map->getName())[0] ?? null;
        if ($name !== null) {
            return $name;
        }

        $parts = array_filter([
            $this->firstPresent($attributes, $map->getGivenName())[0] ?? null,
            $this->firstPresent($attributes, $map->getSurname())[0] ?? null,
        ]);

        return $parts === [] ? null : implode(' ', $parts);
    }

    /**
     * Non-empty, de-duplicated values of the first candidate attribute that has any.
     *
     * @param array<string,string[]> $attributes
     * @param string[] $candidates
     * @return string[]
     */
    private function firstPresent(array $attributes, array $candidates): array
    {
        foreach ($candidates as $candidate) {
            $values = $this->values($attributes[$candidate] ?? []);
            if ($values !== []) {
                return $values;
            }
        }

        return [];
    }

    /**
     * Trimmed, non-empty, de-duplicated string values.
     *
     * @param string[] $values
     * @return string[]
     */
    private function values(array $values): array
    {
        $result = [];
        foreach ($values as $value) {
            $value = trim((string)$value);
            if ($value !== '') {
                $result[$value] = true;
            }
        }

        return array_map('strval', array_keys($result));
    }
}
