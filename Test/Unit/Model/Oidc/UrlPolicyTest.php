<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Oidc;

use DmLab\SsoCore\Model\Oidc\UrlPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class UrlPolicyTest extends TestCase
{
    /**
     * @return array<string, array{string}>
     */
    public static function loopbackHttpProvider(): array
    {
        return [
            'localhost' => ['http://localhost/realms/x'],
            'localhost with port' => ['http://localhost:8080/realms/x'],
            'ipv4' => ['http://127.0.0.1'],
            'ipv4 with port' => ['http://127.0.0.1:9000/oidc'],
            'ipv6' => ['http://[::1]/'],
            'ipv6 with port' => ['http://[::1]:8080/realms/x'],
            'uppercase scheme' => ['HTTP://localhost:8080'],
            'uppercase host' => ['http://LOCALHOST:8080'],
        ];
    }

    #[DataProvider('loopbackHttpProvider')]
    public function testLoopbackHttp(string $url): void
    {
        $policy = new UrlPolicy();

        self::assertTrue($policy->isLoopbackHttp($url));
        self::assertTrue($policy->isAllowed($url, true));
        self::assertFalse($policy->isAllowed($url, false));
        self::assertSame(CURLPROTO_HTTPS | CURLPROTO_HTTP, $policy->curlProtocols($url));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function notLoopbackHttpProvider(): array
    {
        return [
            'lookalike domain' => ['http://localhost.evil.com/'],
            'localhost subdomain' => ['http://foo.localhost/'],
            'private ip' => ['http://10.0.0.1/'],
            'other ipv6' => ['http://[::2]/'],
            'loopback as userinfo' => ['http://localhost@evil.com/'],
            'remote http' => ['http://idp.example/'],
            'ftp' => ['ftp://localhost/'],
            'relative' => ['/realms/x'],
            'empty' => [''],
        ];
    }

    #[DataProvider('notLoopbackHttpProvider')]
    public function testNotLoopbackHttp(string $url): void
    {
        $policy = new UrlPolicy();

        self::assertFalse($policy->isLoopbackHttp($url));
        self::assertFalse($policy->isAllowed($url, true));
        self::assertFalse($policy->isAllowed($url, false));
        self::assertSame(CURLPROTO_HTTPS, $policy->curlProtocols($url));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function httpsProvider(): array
    {
        return [
            'remote' => ['https://idp.example/realms/x'],
            'localhost' => ['https://localhost:8443'],
            'uppercase scheme' => ['HTTPS://idp.example'],
        ];
    }

    #[DataProvider('httpsProvider')]
    public function testHttpsAlwaysAllowedAndNotLoopbackHttp(string $url): void
    {
        $policy = new UrlPolicy();

        self::assertFalse($policy->isLoopbackHttp($url));
        self::assertTrue($policy->isAllowed($url, false));
        self::assertTrue($policy->isAllowed($url, true));
        self::assertSame(CURLPROTO_HTTPS, $policy->curlProtocols($url));
    }
}
