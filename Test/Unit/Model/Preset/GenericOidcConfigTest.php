<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Preset;

use DmLab\SsoCore\Api\GenericOidcConfigInterface;
use DmLab\SsoCore\Model\Preset\GenericOidcConfig;
use Magento\Framework\App\Config\ScopeConfigInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class GenericOidcConfigTest extends TestCase
{
    /**
     * @return array<string, array{string, string, string}>
     */
    public static function getterProvider(): array
    {
        return [
            'issuer url' => ['getIssuerUrl', 'issuer_url', 'https://kc.example/realms/shop/'],
            'display name' => ['getDisplayName', 'display_name', ' Keycloak '],
            'scopes' => ['getScopes', 'scopes', "openid,\nprofile"],
            'groups claim' => ['getGroupsClaim', 'groups_claim', 'roles'],
            'extra auth params' => ['getExtraAuthParams', 'extra_auth_params', "prompt=login\r\n"],
        ];
    }

    #[DataProvider('getterProvider')]
    public function testDefaultScopeReadsRawValueUnderBasePath(string $getter, string $field, string $value): void
    {
        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->expects(self::once())
            ->method('getValue')
            ->with('dmlab_admin_sso/generic/' . $field, ScopeConfigInterface::SCOPE_TYPE_DEFAULT, null)
            ->willReturn($value);

        $config = new GenericOidcConfig($scopeConfig, 'dmlab_admin_sso/generic');

        self::assertSame($value, $config->$getter());
    }

    #[DataProvider('getterProvider')]
    public function testStoreScopeAndTrailingSlashInBasePath(string $getter, string $field, string $value): void
    {
        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->expects(self::once())
            ->method('getValue')
            ->with('dmlab_customer_sso/generic/' . $field, 'store', null)
            ->willReturn($value);

        $config = new GenericOidcConfig($scopeConfig, 'dmlab_customer_sso/generic/', 'store');

        self::assertSame($value, $config->$getter());
    }

    public function testFieldConstantsMatchPaths(): void
    {
        self::assertSame('issuer_url', GenericOidcConfig::FIELD_ISSUER_URL);
        self::assertSame('display_name', GenericOidcConfig::FIELD_DISPLAY_NAME);
        self::assertSame('scopes', GenericOidcConfig::FIELD_SCOPES);
        self::assertSame('groups_claim', GenericOidcConfig::FIELD_GROUPS_CLAIM);
        self::assertSame('extra_auth_params', GenericOidcConfig::FIELD_EXTRA_AUTH_PARAMS);
    }

    public function testGroupsClaimReturnsRawEmptyStringOrNull(): void
    {
        self::assertSame('', $this->configReturning('')->getGroupsClaim());
        self::assertNull($this->configReturning(null)->getGroupsClaim());
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function nonStringProvider(): array
    {
        return [
            'null' => [null],
            'int' => [1],
            'array' => [['a']],
            'bool' => [true],
        ];
    }

    #[DataProvider('nonStringProvider')]
    public function testNonStringValueIsNull(mixed $value): void
    {
        $config = $this->configReturning($value);

        self::assertNull($config->getIssuerUrl());
        self::assertNull($config->getDisplayName());
        self::assertNull($config->getScopes());
        self::assertNull($config->getGroupsClaim());
        self::assertNull($config->getExtraAuthParams());
    }

    public function testImplementsReaderContract(): void
    {
        self::assertInstanceOf(GenericOidcConfigInterface::class, $this->configReturning(null));
    }

    /**
     * @param mixed $value
     */
    private function configReturning(mixed $value): GenericOidcConfig
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturn($value);

        return new GenericOidcConfig($scopeConfig, 'dmlab_admin_sso/generic');
    }
}
