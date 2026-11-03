<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Oidc;

/**
 * URL scheme policy of the OIDC engine: https everywhere, plain http only to a loopback host
 * (a local IdP in development), and only where the caller explicitly allows it.
 */
class UrlPolicy
{
    private const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

    /**
     * Whether the URL is plain http to `localhost`, `127.0.0.1` or `[::1]` (any port).
     *
     * @param string $url
     */
    public function isLoopbackHttp(string $url): bool
    {
        $parts = parse_url($url); // phpcs:ignore Magento2.Functions.DiscouragedFunction
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return false;
        }

        return strtolower($parts['scheme']) === 'http'
            && in_array(strtolower($parts['host']), self::LOOPBACK_HOSTS, true);
    }

    /**
     * Whether the URL is https, or loopback http when `$allowLoopbackHttp` is set.
     *
     * @param string $url
     * @param bool $allowLoopbackHttp
     */
    public function isAllowed(string $url, bool $allowLoopbackHttp): bool
    {
        if (str_starts_with(strtolower($url), 'https://')) {
            return true;
        }

        return $allowLoopbackHttp && $this->isLoopbackHttp($url);
    }

    /**
     * Curl `CURLOPT_PROTOCOLS` mask for a request to the URL.
     *
     * @param string $url
     */
    public function curlProtocols(string $url): int
    {
        return $this->isLoopbackHttp($url) ? CURLPROTO_HTTPS | CURLPROTO_HTTP : CURLPROTO_HTTPS;
    }
}
