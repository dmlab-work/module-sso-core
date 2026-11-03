<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Config\Backend;

use DmLab\SsoCore\Model\Config\Backend\Scopes;

class ScopesTest extends BackendModelTestCase
{
    protected function modelClass(): string
    {
        return Scopes::class;
    }

    public function testScopesStoredNormalized(): void
    {
        self::assertSame('openid profile email groups', $this->saved("profile, email\ngroups openid profile"));
    }

    public function testOpenidPrepended(): void
    {
        self::assertSame('openid email', $this->saved('email'));
    }

    public function testBlankStoredEmpty(): void
    {
        self::assertSame('', $this->saved(" \n "));
    }

    public function testInvalidTokenRejected(): void
    {
        $this->assertRejected('openid "groups"', 'Scopes: Invalid OIDC scope ""groups"".');
    }

    public function testBackslashRejected(): void
    {
        $this->assertRejected('openid a\\b', 'Scopes: Invalid OIDC scope "a\\b".');
    }
}
