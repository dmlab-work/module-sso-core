<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

use DmLab\SsoCore\Exception\SamlMetadataException;
use Magento\Framework\Cache\FrontendInterface;
use Magento\Framework\HTTP\ClientFactory;

/**
 * Fetches SAML IdP metadata over HTTPS and caches the raw XML once it parses.
 *
 * The HTTPS fetch is the trust anchor; metadata signatures are not validated.
 */
class IdpMetadataClient
{
    private const CACHE_PREFIX = 'dmlab_ssocore_saml_metadata_';

    /**
     * Inject HTTP client factory, cache, parser, cache lifetime and timeouts (seconds).
     *
     * @param ClientFactory $httpClientFactory
     * @param FrontendInterface $cache
     * @param IdpMetadataParser $parser
     * @param int $cacheLifetime
     * @param int $connectTimeout
     * @param int $timeout
     */
    public function __construct(
        private readonly ClientFactory $httpClientFactory,
        private readonly FrontendInterface $cache,
        private readonly IdpMetadataParser $parser,
        private readonly int $cacheLifetime = 3600,
        private readonly int $connectTimeout = 5,
        private readonly int $timeout = 10
    ) {
    }

    /**
     * Resolve IdP metadata from a URL, using the cache when warm.
     *
     * @param string $url
     * @param string|null $entityId selects the IdP in a multi-entity document
     * @throws SamlMetadataException
     */
    public function fetch(string $url, ?string $entityId = null): IdpMetadata
    {
        if (!str_starts_with(strtolower($url), 'https://')) {
            throw new SamlMetadataException(sprintf('SAML metadata URL must use HTTPS: "%s".', $url));
        }

        $cacheId = self::CACHE_PREFIX . hash('sha256', $url);
        $cached = $this->cache->load($cacheId);
        if (is_string($cached) && $cached !== '') {
            return $this->parser->parse($cached, $entityId);
        }

        $xml = $this->download($url);
        $metadata = $this->parser->parse($xml, $entityId);
        $this->cache->save($xml, $cacheId, [], $this->cacheLifetime);

        return $metadata;
    }

    /**
     * Download the metadata document with a fresh, HTTPS-only, bounded client.
     *
     * @param string $url
     * @throws SamlMetadataException
     */
    private function download(string $url): string
    {
        $client = $this->httpClientFactory->create();
        $client->setTimeout($this->timeout);
        $client->setOption(CURLOPT_CONNECTTIMEOUT, $this->connectTimeout);
        $client->setOption(CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
        try {
            $client->get($url);
        } catch (\Throwable $e) {
            throw new SamlMetadataException('Failed to fetch SAML IdP metadata: ' . $e->getMessage(), 0, $e);
        }

        $status = (int)$client->getStatus();
        if ($status !== 200) {
            throw new SamlMetadataException(
                sprintf('SAML IdP metadata request returned HTTP %d for "%s".', $status, $url)
            );
        }

        return (string)$client->getBody();
    }
}
