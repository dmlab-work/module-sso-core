<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Preset;

use DmLab\SsoCore\Api\GenericOidcConfigInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;

/**
 * {@see GenericOidcConfigInterface} over ScopeConfig: reads `<basePath>/<field>` in the
 * configured scope type (current scope). Consumers wire it with a di.xml virtualType.
 */
class GenericOidcConfig implements GenericOidcConfigInterface
{
    public const FIELD_ISSUER_URL = 'issuer_url';
    public const FIELD_DISPLAY_NAME = 'display_name';
    public const FIELD_SCOPES = 'scopes';
    public const FIELD_GROUPS_CLAIM = 'groups_claim';
    public const FIELD_EXTRA_AUTH_PARAMS = 'extra_auth_params';

    /**
     * @var string
     */
    private string $basePath;

    /**
     * @param ScopeConfigInterface $scopeConfig
     * @param string $basePath config path prefix, e.g. `dmlab_admin_sso/generic`
     * @param string $scopeType
     */
    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        string $basePath,
        private readonly string $scopeType = ScopeConfigInterface::SCOPE_TYPE_DEFAULT
    ) {
        $this->basePath = rtrim($basePath, '/');
    }

    /**
     * @inheritDoc
     */
    public function getIssuerUrl(): ?string
    {
        return $this->read(self::FIELD_ISSUER_URL);
    }

    /**
     * @inheritDoc
     */
    public function getDisplayName(): ?string
    {
        return $this->read(self::FIELD_DISPLAY_NAME);
    }

    /**
     * @inheritDoc
     */
    public function getScopes(): ?string
    {
        return $this->read(self::FIELD_SCOPES);
    }

    /**
     * @inheritDoc
     */
    public function getGroupsClaim(): ?string
    {
        return $this->read(self::FIELD_GROUPS_CLAIM);
    }

    /**
     * @inheritDoc
     */
    public function getExtraAuthParams(): ?string
    {
        return $this->read(self::FIELD_EXTRA_AUTH_PARAMS);
    }

    /**
     * Raw string value of a field, or null when unset or not a string.
     *
     * @param string $field
     */
    private function read(string $field): ?string
    {
        $value = $this->scopeConfig->getValue($this->basePath . '/' . $field, $this->scopeType);

        return is_string($value) ? $value : null;
    }
}
