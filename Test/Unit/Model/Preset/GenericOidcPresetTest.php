<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Preset;

use DmLab\SsoCore\Api\AuthorizationParamsProviderInterface;
use DmLab\SsoCore\Api\DiscoveryIssuerPolicyInterface;
use DmLab\SsoCore\Api\GenericOidcConfigInterface;
use DmLab\SsoCore\Api\ProviderPresetInterface;
use DmLab\SsoCore\Model\Oidc\UrlPolicy;
use DmLab\SsoCore\Model\Preset\GenericOidcConfig;
use DmLab\SsoCore\Model\Preset\GenericOidcConfigParser;
use DmLab\SsoCore\Model\Preset\GenericOidcPreset;
use Magento\Framework\App\Config\ScopeConfigInterface;
use PHPUnit\Framework\TestCase;

class GenericOidcPresetTest extends TestCase
{
    public function testImplementsAllPresetInterfaces(): void
    {
        $preset = $this->preset();

        self::assertInstanceOf(ProviderPresetInterface::class, $preset);
        self::assertInstanceOf(AuthorizationParamsProviderInterface::class, $preset);
        self::assertInstanceOf(DiscoveryIssuerPolicyInterface::class, $preset);
    }

    public function testCodeAndIcon(): void
    {
        $preset = $this->preset();

        self::assertSame('generic', GenericOidcPreset::CODE);
        self::assertSame('generic', $preset->getCode());
        self::assertNull($preset->getButtonIconUrl());
    }

    public function testDefaultLabels(): void
    {
        $preset = $this->preset();

        self::assertSame('SSO', $preset->getLabel());
        self::assertSame('Sign in with SSO', $preset->getButtonLabel());
    }

    public function testBlankDisplayNameFallsBackToDefault(): void
    {
        $preset = $this->preset(['displayName' => '  ']);

        self::assertSame('Sign in with SSO', $preset->getButtonLabel());
    }

    public function testConfiguredLabels(): void
    {
        $preset = $this->preset(['displayName' => ' Keycloak ']);

        self::assertSame('Keycloak', $preset->getLabel());
        self::assertSame('Sign in with Keycloak', $preset->getButtonLabel());
    }

    public function testDiscoveryUrlFromReader(): void
    {
        $preset = $this->preset(['issuerUrl' => 'https://kc.example/realms/shop/']);

        self::assertSame(
            'https://kc.example/realms/shop/.well-known/openid-configuration',
            $preset->buildDiscoveryUrl(['client_id' => 'abc'])
        );
    }

    public function testDiscoveryUrlConfigOverrideWins(): void
    {
        $preset = $this->preset(['issuerUrl' => 'https://kc.example/realms/shop']);

        self::assertSame(
            'https://auth.example/.well-known/openid-configuration',
            $preset->buildDiscoveryUrl([GenericOidcPreset::CONFIG_ISSUER_URL => 'https://auth.example'])
        );
    }

    public function testBlankDiscoveryOverrideIsNotReplacedByReader(): void
    {
        $preset = $this->preset(['issuerUrl' => 'https://kc.example/realms/shop']);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The OIDC issuer URL is not configured.');

        $preset->buildDiscoveryUrl([GenericOidcPreset::CONFIG_ISSUER_URL => '']);
    }

    public function testMissingIssuerThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The OIDC issuer URL is not configured.');

        $this->preset()->buildDiscoveryUrl([]);
    }

    public function testInvalidIssuerThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The OIDC issuer URL must use https (http is allowed only for localhost).');

        $this->preset(['issuerUrl' => 'http://kc.example'])->buildDiscoveryUrl([]);
    }

    public function testUnsetScopesAndGroupsClaim(): void
    {
        $preset = $this->preset();

        self::assertSame(['openid', 'profile', 'email'], $preset->getDefaultScopes());
        self::assertNull($preset->getGroupsClaim());
    }

    public function testConfiguredScopesAndGroupsClaim(): void
    {
        $preset = $this->preset(['scopes' => 'profile, email groups', 'groupsClaim' => ' roles ']);

        self::assertSame(['openid', 'profile', 'email', 'groups'], $preset->getDefaultScopes());
        self::assertSame('roles', $preset->getGroupsClaim());
    }

    public function testClearedGroupsClaimMeansNoGroups(): void
    {
        self::assertNull($this->preset(['groupsClaim' => ''])->getGroupsClaim());
    }

    public function testExtraParamsFromReader(): void
    {
        $preset = $this->preset(['extraAuthParams' => "# hint\nprompt=select_account\r\nkc_idp_hint=google"]);

        self::assertSame(
            ['prompt' => 'select_account', 'kc_idp_hint' => 'google'],
            $preset->getAuthorizationParams(['client_id' => 'abc'])
        );
    }

    public function testExtraParamsDefaultEmpty(): void
    {
        self::assertSame([], $this->preset()->getAuthorizationParams([]));
    }

    public function testExtraParamsConfigOverrideWins(): void
    {
        $preset = $this->preset(['extraAuthParams' => 'prompt=login']);

        self::assertSame([], $preset->getAuthorizationParams([GenericOidcPreset::CONFIG_EXTRA_AUTH_PARAMS => '']));
        self::assertSame(
            ['acr_values' => 'mfa'],
            $preset->getAuthorizationParams([GenericOidcPreset::CONFIG_EXTRA_AUTH_PARAMS => 'acr_values=mfa'])
        );
    }

    public function testInvalidExtraParamsThrow(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Parameter "scope" is reserved.');

        $this->preset(['extraAuthParams' => 'scope=admin'])->getAuthorizationParams([]);
    }

    public function testRequiresIssuerMatchAlways(): void
    {
        $preset = $this->preset();

        self::assertTrue($preset->requiresIssuerMatch([]));
        self::assertTrue($preset->requiresIssuerMatch(['client_id' => 'abc', 'issuer_url' => 'https://kc.example']));
    }

    public function testWiredOnScopeConfigReaderInStoreScope(): void
    {
        $values = [
            'dmlab_customer_sso/generic/issuer_url' => 'https://kc.example/realms/shop/',
            'dmlab_customer_sso/generic/display_name' => 'Keycloak',
            'dmlab_customer_sso/generic/scopes' => 'openid profile email groups',
            'dmlab_customer_sso/generic/groups_claim' => 'groups',
            'dmlab_customer_sso/generic/extra_auth_params' => 'prompt=select_account',
        ];
        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->expects(self::atLeastOnce())->method('getValue')->willReturnCallback(
            static function (string $path, string $scopeType, $scopeCode = null) use ($values) {
                self::assertSame('store', $scopeType);
                self::assertNull($scopeCode);

                return $values[$path] ?? null;
            }
        );

        $preset = new GenericOidcPreset(
            new GenericOidcConfig($scopeConfig, 'dmlab_customer_sso/generic', 'store'),
            new GenericOidcConfigParser(new UrlPolicy())
        );

        self::assertSame('Sign in with Keycloak', $preset->getButtonLabel());
        self::assertSame(
            'https://kc.example/realms/shop/.well-known/openid-configuration',
            $preset->buildDiscoveryUrl([])
        );
        self::assertSame(['openid', 'profile', 'email', 'groups'], $preset->getDefaultScopes());
        self::assertSame('groups', $preset->getGroupsClaim());
        self::assertSame(['prompt' => 'select_account'], $preset->getAuthorizationParams([]));
    }

    /**
     * @param array<string, string|null> $values reader values keyed by getter suffix
     */
    private function preset(array $values = []): GenericOidcPreset
    {
        $config = $this->createStub(GenericOidcConfigInterface::class);
        $config->method('getIssuerUrl')->willReturn($values['issuerUrl'] ?? null);
        $config->method('getDisplayName')->willReturn($values['displayName'] ?? null);
        $config->method('getScopes')->willReturn($values['scopes'] ?? null);
        $config->method('getGroupsClaim')->willReturn($values['groupsClaim'] ?? null);
        $config->method('getExtraAuthParams')->willReturn($values['extraAuthParams'] ?? null);

        return new GenericOidcPreset($config, new GenericOidcConfigParser(new UrlPolicy()));
    }
}
