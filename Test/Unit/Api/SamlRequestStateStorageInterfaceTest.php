<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Api;

use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;
use DmLab\SsoCore\Api\SamlRequestStateStorageInterface;
use DmLab\SsoCore\Model\Saml\AuthnRequest;
use PHPUnit\Framework\TestCase;

class SamlRequestStateStorageInterfaceTest extends TestCase
{
    private function inMemoryStorage(): SamlRequestStateStorageInterface
    {
        return new class implements SamlRequestStateStorageInterface {
            /** @var array<string, SamlRequestStateInterface> */
            private array $store = [];

            public function save(SamlRequestStateInterface $state): void
            {
                $this->store[$state->getRelayState()] = $state;
            }

            public function consume(string $relayState): ?SamlRequestStateInterface
            {
                $found = $this->store[$relayState] ?? null;
                unset($this->store[$relayState]);

                return $found;
            }
        };
    }

    public function testRoundTripsSavedState(): void
    {
        $storage = $this->inMemoryStorage();
        $storage->save(new AuthnRequest('https://idp/sso?SAMLRequest=x', 'rs', 'ONELOGIN_id', 'https://idp'));
        $loaded = $storage->consume('rs');

        self::assertInstanceOf(SamlRequestStateInterface::class, $loaded);
        self::assertSame('rs', $loaded->getRelayState());
        self::assertSame('ONELOGIN_id', $loaded->getRequestId());
        self::assertSame('https://idp', $loaded->getIdpEntityId());
    }

    public function testConsumeIsSingleUse(): void
    {
        $storage = $this->inMemoryStorage();
        $storage->save(new AuthnRequest('https://idp/sso', 'rs', 'id', 'https://idp'));

        self::assertNotNull($storage->consume('rs'));
        self::assertNull($storage->consume('rs'));
        self::assertNull($storage->consume('unknown'));
    }
}
