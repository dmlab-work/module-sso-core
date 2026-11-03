<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Preset;

use DmLab\SsoCore\Model\Oidc\AuthorizationRequestFactory;
use DmLab\SsoCore\Model\Oidc\UrlPolicy;

/**
 * Validates and normalizes the raw generic OIDC config values (issuer, scopes, groups claim,
 * display name, extra authorization params). Shared by the preset and the config backend models.
 */
class GenericOidcConfigParser
{
    public const DEFAULT_DISPLAY_NAME = 'SSO';
    public const DEFAULT_SCOPES = ['openid', 'profile', 'email'];

    private const DISCOVERY_SUFFIX = '/.well-known/openid-configuration';
    private const OPENID_SCOPE = 'openid';

    /**
     * RFC 6749 §3.3 scope-token: printable ASCII except space, `"` and `\`.
     */
    private const SCOPE_TOKEN_PATTERN = '/^[\x21\x23-\x5B\x5D-\x7E]+$/';
    private const PARAM_NAME_PATTERN = '/^[A-Za-z0-9_.\-]+$/';

    /**
     * @param UrlPolicy $urlPolicy
     */
    public function __construct(
        private readonly UrlPolicy $urlPolicy
    ) {
    }

    /**
     * Discovery URL for an issuer URL, or a full discovery URL kept as-is.
     *
     * @param string $issuerUrl
     * @throws \InvalidArgumentException
     */
    public function discoveryUrl(string $issuerUrl): string
    {
        $value = trim($issuerUrl);
        if ($value === '') {
            throw new \InvalidArgumentException('The OIDC issuer URL is not configured.');
        }

        $parts = parse_url($value); // phpcs:ignore Magento2.Functions.DiscouragedFunction
        if (!is_array($parts) || !isset($parts['scheme']) || ($parts['host'] ?? '') === '') {
            throw new \InvalidArgumentException('The OIDC issuer URL must be an absolute URL.');
        }
        if (!$this->urlPolicy->isAllowed($value, true)) {
            throw new \InvalidArgumentException(
                'The OIDC issuer URL must use https (http is allowed only for localhost).'
            );
        }
        if (str_contains($value, '?') || str_contains($value, '#') || isset($parts['user']) || isset($parts['pass'])) {
            throw new \InvalidArgumentException(
                'The OIDC issuer URL must not contain a query string, fragment or credentials.'
            );
        }

        $value = rtrim($value, '/');
        if (str_ends_with($value, 'openid-configuration')) {
            if (!str_ends_with($value, self::DISCOVERY_SUFFIX)) {
                throw new \InvalidArgumentException(
                    'A full OIDC discovery URL must end with /.well-known/openid-configuration.'
                );
            }

            return $value;
        }

        return $value . self::DISCOVERY_SUFFIX;
    }

    /**
     * Scope list split on whitespace/commas, deduplicated, `openid` first; blank → defaults.
     *
     * @param string|null $raw
     * @return string[]
     * @throws \InvalidArgumentException
     */
    public function scopes(?string $raw): array
    {
        $tokens = preg_split('/[\s,]+/', (string)$raw, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        if ($tokens === []) {
            return self::DEFAULT_SCOPES;
        }

        foreach ($tokens as $token) {
            if (!preg_match(self::SCOPE_TOKEN_PATTERN, $token)) {
                throw new \InvalidArgumentException(sprintf('Invalid OIDC scope "%s".', $token));
            }
        }

        $scopes = array_values(array_diff(array_unique($tokens), [self::OPENID_SCOPE]));
        array_unshift($scopes, self::OPENID_SCOPE);

        return $scopes;
    }

    /**
     * Groups claim name; blank → null (no group mapping).
     *
     * Magento saves a cleared field as NULL, so the `groups` default comes from the consumer's config.xml.
     *
     * @param string|null $raw
     */
    public function groupsClaim(?string $raw): ?string
    {
        $value = trim((string)$raw);

        return $value === '' ? null : $value;
    }

    /**
     * Display name, blank → default.
     *
     * @param string|null $raw
     */
    public function displayName(?string $raw): string
    {
        $value = trim((string)$raw);

        return $value === '' ? self::DEFAULT_DISPLAY_NAME : $value;
    }

    /**
     * Extra authorization params, one `key=value` per line; blank lines and `#` comments skipped.
     *
     * @param string|null $raw
     * @return array<string,string>
     * @throws \InvalidArgumentException
     */
    public function authorizationParams(?string $raw): array
    {
        $params = [];
        foreach (preg_split('/\R/', (string)$raw) ?: [] as $index => $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            if (!str_contains($line, '=')) {
                throw new \InvalidArgumentException(sprintf('Line %d is not key=value.', $index + 1));
            }

            [$key, $value] = explode('=', $line, 2);
            $key = trim($key);
            $value = trim($value);
            if (!preg_match(self::PARAM_NAME_PATTERN, $key)) {
                throw new \InvalidArgumentException(sprintf('Parameter name "%s" is invalid.', $key));
            }
            if (in_array($key, AuthorizationRequestFactory::RESERVED_PARAMS, true)) {
                throw new \InvalidArgumentException(sprintf('Parameter "%s" is reserved.', $key));
            }
            if ($value === '') {
                throw new \InvalidArgumentException(sprintf('Parameter "%s" has no value.', $key));
            }
            if (array_key_exists($key, $params)) {
                throw new \InvalidArgumentException(sprintf('Parameter "%s" is set twice.', $key));
            }
            $params[$key] = $value;
        }

        return $params;
    }
}
