<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Config\Backend;

use DmLab\SsoCore\Model\Config\Backend\ExtraAuthParams;

class ExtraAuthParamsTest extends BackendModelTestCase
{
    protected function modelClass(): string
    {
        return ExtraAuthParams::class;
    }

    public function testValidParamsStoredAsEnteredTrimmed(): void
    {
        $value = "# Keycloak\nprompt = select_account\r\nkc_idp_hint=google";
        self::assertSame($value, $this->saved("\n  " . $value . "  \n"));
    }

    public function testBlankStoredEmpty(): void
    {
        self::assertSame('', $this->saved("  \r\n "));
    }

    public function testLineWithoutEqualsRejected(): void
    {
        $this->assertRejected("prompt=login\nbroken", 'Extra authorization parameters: Line 2 is not key=value.');
    }

    public function testReservedKeyRejected(): void
    {
        $this->assertRejected(
            'redirect_uri=https://evil.example',
            'Extra authorization parameters: Parameter "redirect_uri" is reserved.'
        );
    }

    public function testDuplicateKeyRejected(): void
    {
        $this->assertRejected(
            "prompt=login\nprompt=none",
            'Extra authorization parameters: Parameter "prompt" is set twice.'
        );
    }
}
