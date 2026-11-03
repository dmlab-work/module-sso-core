<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml;

use DmLab\SsoCore\Exception\SamlMetadataException;
use DmLab\SsoCore\Model\Saml\IdpMetadataClient;
use DmLab\SsoCore\Model\Saml\IdpMetadataParser;
use Magento\Framework\Cache\FrontendInterface;
use Magento\Framework\HTTP\ClientFactory;
use Magento\Framework\HTTP\ClientInterface;
use PHPUnit\Framework\TestCase;

class IdpMetadataClientTest extends TestCase
{
    private const URL = 'https://keycloak.example.com/realms/magento/protocol/saml/descriptor';

    private function client(ClientInterface $http, FrontendInterface $cache): IdpMetadataClient
    {
        $factory = $this->createStub(ClientFactory::class);
        $factory->method('create')->willReturn($http);

        return new IdpMetadataClient($factory, $cache, new IdpMetadataParser());
    }

    private function coldCache(): FrontendInterface
    {
        $cache = $this->createStub(FrontendInterface::class);
        $cache->method('load')->willReturn(false);

        return $cache;
    }

    private function noSaveCache(): FrontendInterface
    {
        $cache = $this->createMock(FrontendInterface::class);
        $cache->method('load')->willReturn(false);
        $cache->expects(self::never())->method('save');

        return $cache;
    }

    /**
     * @return ClientInterface&\PHPUnit\Framework\MockObject\MockObject
     */
    private function httpMock(int $status, string $body): ClientInterface
    {
        $http = $this->createMock(ClientInterface::class);
        $http->method('getStatus')->willReturn($status);
        $http->method('getBody')->willReturn($body);

        return $http;
    }

    private function http(int $status, string $body): ClientInterface
    {
        $http = $this->createStub(ClientInterface::class);
        $http->method('getStatus')->willReturn($status);
        $http->method('getBody')->willReturn($body);

        return $http;
    }

    public function testFetchesParsesAndCaches(): void
    {
        $xml = IdpMetadataParserTest::fixture('keycloak.xml');
        $cache = $this->createMock(FrontendInterface::class);
        $cache->method('load')->willReturn(false);
        $cache->expects(self::once())->method('save')
            ->with($xml, 'dmlab_ssocore_saml_metadata_' . hash('sha256', self::URL), [], 3600);
        $http = $this->httpMock(200, $xml);
        $http->expects(self::once())->method('get')->with(self::URL);

        $metadata = $this->client($http, $cache)->fetch(self::URL);

        self::assertSame('https://keycloak.example.com/realms/magento', $metadata->getEntityId());
    }

    public function testSetsHttpsOnlyCurlOptionsAndTimeouts(): void
    {
        $http = $this->httpMock(200, IdpMetadataParserTest::fixture('keycloak.xml'));
        $options = [];
        $http->method('setOption')->willReturnCallback(
            function (int $name, $value) use (&$options): void {
                $options[$name] = $value;
            }
        );
        $http->expects(self::once())->method('setTimeout')->with(10);

        $this->client($http, $this->coldCache())->fetch(self::URL);

        self::assertSame(CURLPROTO_HTTPS, $options[CURLOPT_PROTOCOLS]);
        self::assertSame(5, $options[CURLOPT_CONNECTTIMEOUT]);
    }

    public function testHttpUrlRejectedBeforeAnyRequest(): void
    {
        $factory = $this->createMock(ClientFactory::class);
        $factory->expects(self::never())->method('create');
        $cache = $this->createMock(FrontendInterface::class);
        $cache->expects(self::never())->method('load');

        $this->expectException(SamlMetadataException::class);
        $this->expectExceptionMessage('must use HTTPS');

        (new IdpMetadataClient($factory, $cache, new IdpMetadataParser()))
            ->fetch('http://keycloak.example.com/descriptor');
    }

    public function testNon200Rejected(): void
    {
        $cache = $this->noSaveCache();

        $this->expectException(SamlMetadataException::class);
        $this->expectExceptionMessage('HTTP 404');

        $this->client($this->http(404, 'not found'), $cache)->fetch(self::URL);
    }

    public function testTransportExceptionWrapped(): void
    {
        $http = $this->createStub(ClientInterface::class);
        $http->method('get')->willThrowException(new \Exception('Connection timed out'));

        $this->expectException(SamlMetadataException::class);
        $this->expectExceptionMessage('Connection timed out');

        $this->client($http, $this->coldCache())->fetch(self::URL);
    }

    public function testCacheHitSkipsHttp(): void
    {
        $cache = $this->createMock(FrontendInterface::class);
        $cache->method('load')->willReturn(IdpMetadataParserTest::fixture('two-entities.xml'));
        $cache->expects(self::never())->method('save');
        $factory = $this->createMock(ClientFactory::class);
        $factory->expects(self::never())->method('create');

        $metadata = (new IdpMetadataClient($factory, $cache, new IdpMetadataParser()))
            ->fetch(self::URL, 'https://idp-one.example.com/saml');

        self::assertSame('https://idp-one.example.com/saml/sso', $metadata->getSsoUrl());
    }

    public function testInvalidXmlNotCached(): void
    {
        $cache = $this->noSaveCache();

        $this->expectException(SamlMetadataException::class);

        $this->client($this->http(200, IdpMetadataParserTest::fixture('post-only.xml')), $cache)->fetch(self::URL);
    }
}
