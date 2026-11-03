<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Preset;

use DmLab\SsoCore\Api\AuthorizationParamsProviderInterface;
use DmLab\SsoCore\Api\DiscoveryIssuerPolicyInterface;
use DmLab\SsoCore\Api\GenericOidcConfigInterface;
use DmLab\SsoCore\Api\ProviderPresetInterface;

/**
 * Preset for any standard OIDC IdP without a dedicated plugin, driven entirely by a
 * consumer-supplied {@see GenericOidcConfigInterface} reader. An explicit `$config` key
 * overrides the stored value.
 */
class GenericOidcPreset implements
    ProviderPresetInterface,
    AuthorizationParamsProviderInterface,
    DiscoveryIssuerPolicyInterface
{
    public const CODE = 'generic';
    public const CONFIG_ISSUER_URL = 'issuer_url';
    public const CONFIG_EXTRA_AUTH_PARAMS = 'extra_auth_params';

    /**
     * @param GenericOidcConfigInterface $config
     * @param GenericOidcConfigParser $parser
     */
    public function __construct(
        private readonly GenericOidcConfigInterface $config,
        private readonly GenericOidcConfigParser $parser
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return self::CODE;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return $this->parser->displayName($this->config->getDisplayName());
    }

    /**
     * @inheritDoc
     *
     * @throws \InvalidArgumentException on an invalid or missing issuer URL
     */
    public function buildDiscoveryUrl(array $config): string
    {
        $issuerUrl = array_key_exists(self::CONFIG_ISSUER_URL, $config)
            ? (string)$config[self::CONFIG_ISSUER_URL]
            : (string)$this->config->getIssuerUrl();

        return $this->parser->discoveryUrl($issuerUrl);
    }

    /**
     * @inheritDoc
     *
     * @throws \InvalidArgumentException on invalid stored scopes
     */
    public function getDefaultScopes(): array
    {
        return $this->parser->scopes($this->config->getScopes());
    }

    /**
     * @inheritDoc
     */
    public function getGroupsClaim(): ?string
    {
        return $this->parser->groupsClaim($this->config->getGroupsClaim());
    }

    /**
     * @inheritDoc
     */
    public function getButtonLabel(): string
    {
        return 'Sign in with ' . $this->getLabel();
    }

    /**
     * @inheritDoc
     */
    public function getButtonIconUrl(): ?string
    {
        return null;
    }

    /**
     * @inheritDoc
     *
     * @throws \InvalidArgumentException on invalid extra params
     */
    public function getAuthorizationParams(array $config): array
    {
        $raw = array_key_exists(self::CONFIG_EXTRA_AUTH_PARAMS, $config)
            ? (string)$config[self::CONFIG_EXTRA_AUTH_PARAMS]
            : $this->config->getExtraAuthParams();

        return $this->parser->authorizationParams($raw);
    }

    /**
     * Always true: a generic IdP has no known issuer quirk, so OIDC Discovery §4.3 issuer match stays on.
     *
     * @param array<string,mixed> $config
     * @SuppressWarnings(PHPMD.UnusedFormalParameter)
     */
    public function requiresIssuerMatch(array $config): bool
    {
        return true;
    }
}
