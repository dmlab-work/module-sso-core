<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Config\Backend;

use DmLab\SsoCore\Model\Config\Backend\IssuerUrl;

class IssuerUrlTest extends BackendModelTestCase
{
    protected function modelClass(): string
    {
        return IssuerUrl::class;
    }

    public function testValidIssuerStoredTrimmed(): void
    {
        self::assertSame('https://kc.example/realms/shop/', $this->saved("  https://kc.example/realms/shop/ \n"));
    }

    public function testFullDiscoveryUrlStoredAsEntered(): void
    {
        $url = 'https://kc.example/realms/shop/.well-known/openid-configuration';
        self::assertSame($url, $this->saved($url));
    }

    public function testLoopbackHttpAccepted(): void
    {
        self::assertSame('http://localhost:8080/realms/x', $this->saved('http://localhost:8080/realms/x'));
    }

    public function testBlankStoredEmpty(): void
    {
        self::assertSame('', $this->saved('   '));
    }

    public function testHttpRejected(): void
    {
        $this->assertRejected(
            'http://kc.example',
            'Issuer URL: The OIDC issuer URL must use https (http is allowed only for localhost).'
        );
    }

    public function testQueryRejected(): void
    {
        $this->assertRejected(
            'https://kc.example/realms/shop?x=1',
            'Issuer URL: The OIDC issuer URL must not contain a query string, fragment or credentials.'
        );
    }

    public function testRelativeRejected(): void
    {
        $this->assertRejected('kc.example/realms/x', 'Issuer URL: The OIDC issuer URL must be an absolute URL.');
    }
}
