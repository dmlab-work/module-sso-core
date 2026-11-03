<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit;

use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;
use DmLab\SsoCore\Api\SamlReplayGuardInterface;
use DmLab\SsoCore\Api\SamlRequestStateStorageInterface;
use DmLab\SsoCore\Exception\SamlReplayException;
use DmLab\SsoCore\Exception\SamlResponseException;
use DmLab\SsoCore\Model\Mapping\MappingEngine;
use DmLab\SsoCore\Model\Saml\AttributeMap;
use DmLab\SsoCore\Model\Saml\AuthnRequest;
use DmLab\SsoCore\Model\Saml\AuthnRequestFactory;
use DmLab\SsoCore\Model\Saml\IdpMetadata;
use DmLab\SsoCore\Model\Saml\IdpMetadataParser;
use DmLab\SsoCore\Model\Saml\ResponseValidator;
use DmLab\SsoCore\Model\Saml\SamlIdentityFactory;
use DmLab\SsoCore\Model\Saml\SettingsFactory;
use DmLab\SsoCore\Model\Saml\SpConfig;
use DmLab\SsoCore\Model\Saml\SpMetadataBuilder;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\KeyMaterial;
use DmLab\SsoCore\Test\Unit\Model\Saml\Fixture\SamlResponseBuilder as Builder;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Utils;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * A consumer stub drives the SAML engine through its public surface only, under an error handler
 * that throws on every E_* (as Magento's App\ErrorHandler does).
 */
class SamlAcceptanceFlowTest extends TestCase
{
    public const IDP_ENTITY_ID = 'https://keycloak.example.com/realms/magento';
    public const IDP_SSO_URL = 'https://keycloak.example.com/realms/magento/protocol/saml';
    public const ROLE_RULES = ['/admins' => '1', '/support' => '7'];
    public const DEFAULT_ROLE = '9';

    /** @var array<string, mixed> */
    private array $server = [];

    protected function setUp(): void
    {
        $this->server = $_SERVER;
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->server;
        Utils::setBaseURL('');
    }

    public function testSignedSolicitedFlowAndReplay(): void
    {
        $this->strict(function (): void {
            $flow = $this->flow($this->sp());
            $request = $flow->start();

            $response = Builder::create()->issuer(self::IDP_ENTITY_ID)->inResponseTo($request->getRequestId())
                ->nameId('kc-user-42', Constants::NAMEID_PERSISTENT)
                ->attribute('email', 'jane@example.com')
                ->attribute('givenName', 'Jane')
                ->attribute('surname', 'Doe')
                ->attribute('groups', '/support', '/admins', '/everyone')
                ->build();

            $result = $flow->acs($response, $request->getRelayState());
            self::assertSame('kc-user-42', $result['identity']->getSubjectId());
            self::assertSame(self::IDP_ENTITY_ID, $result['identity']->getIssuer());
            self::assertSame('jane@example.com', $result['identity']->getEmail());
            self::assertFalse($result['identity']->isEmailVerified());
            self::assertSame('Jane Doe', $result['identity']->getName());
            self::assertSame(['1', '7'], $result['roles']);

            // RelayState already consumed → unsolicited path; the response still carries InResponseTo.
            $relayState = $request->getRelayState();
            $this->assertRejected('unsolicited_response', fn () => $flow->acs($response, $relayState));
            $open = $this->flow($this->sp(allowIdpInitiated: true));
            $this->assertRejected('unsolicited_in_response_to', fn () => $open->acs($response, $relayState));
        });
    }

    public function testEncryptedSolicitedFlowWithSignedRequest(): void
    {
        $this->strict(function (): void {
            $flow = $this->flow($this->sp(withKey: true));
            $request = $flow->start();
            parse_str((string)parse_url($request->getUrl(), PHP_URL_QUERY), $query);
            self::assertSame(XMLSecurityKey::RSA_SHA256, $query['SigAlg'] ?? null);
            self::assertArrayHasKey('Signature', $query);

            $response = Builder::create()->issuer(self::IDP_ENTITY_ID)->inResponseTo($request->getRequestId())
                ->nameId('enc@example.com')
                ->attribute('groups', '/everyone')
                ->encryptTo(KeyMaterial::SP)
                ->build();
            self::assertStringNotContainsString('enc@example.com', (string)base64_decode($response));

            $result = $flow->acs($response, $request->getRelayState());
            self::assertSame('enc@example.com', $result['identity']->getSubjectId());
            self::assertSame([self::DEFAULT_ROLE], $result['roles']);
        });
    }

    public function testUnsolicitedReplayIsCaughtByReplayGuard(): void
    {
        $this->strict(function (): void {
            $flow = $this->flow($this->sp(allowIdpInitiated: true));
            $response = Builder::create()->issuer(self::IDP_ENTITY_ID)->attribute('groups', '/admins')->build();

            self::assertSame(['1'], $flow->acs($response, '')['roles']);
            $this->assertRejected('replayed', fn () => $flow->acs($response, ''));
        });
    }

    public function testUnsolicitedRejectedByDefault(): void
    {
        $this->strict(function (): void {
            $flow = $this->flow($this->sp());
            $response = Builder::create()->issuer(self::IDP_ENTITY_ID)->build();

            $this->assertRejected('unsolicited_response', fn () => $flow->acs($response, 'unknown-relay-state'));
        });
    }

    /**
     * Run under a handler that turns every PHP notice/warning/deprecation into an exception.
     */
    private function strict(callable $test): void
    {
        $level = error_reporting(E_ALL);
        set_error_handler(static function (int $errno, string $errstr, string $file, int $line): bool {
            throw new \ErrorException($errstr, 0, $errno, $file, $line);
        });
        try {
            $test();
        } finally {
            restore_error_handler();
            error_reporting($level);
        }
    }

    private function assertRejected(string $reason, callable $call): void
    {
        try {
            $call();
            self::fail('Expected SamlResponseException with reason ' . $reason);
        } catch (SamlResponseException $e) {
            self::assertSame($reason, $e->getReason());
        }
    }

    private function sp(bool $withKey = false, bool $allowIdpInitiated = false): SpConfig
    {
        return new SpConfig(
            Builder::AUDIENCE,
            Builder::ACS_URL,
            Constants::NAMEID_UNSPECIFIED,
            $withKey ? KeyMaterial::certificate(KeyMaterial::SP) : null,
            $withKey ? KeyMaterial::privateKey(KeyMaterial::SP) : null,
            $withKey,
            $withKey,
            false,
            $allowIdpInitiated
        );
    }

    /**
     * Consumer stub: the start + ACS controllers of a product module, wired from public classes.
     */
    private function flow(SpConfig $sp): object
    {
        $metadataXml = strtr(
            (string)file_get_contents(__DIR__ . '/Model/Saml/_files/keycloak.xml'),
            ['%SIGNING_CERT%' => KeyMaterial::certificateBase64(KeyMaterial::IDP)]
        );
        $idp = (new IdpMetadataParser())->parse($metadataXml);
        self::assertSame(self::IDP_ENTITY_ID, $idp->getEntityId());
        self::assertSame(self::IDP_SSO_URL, $idp->getSsoUrl());

        $settingsFactory = new SettingsFactory();
        $spMetadata = (new SpMetadataBuilder($settingsFactory))->build($sp);
        self::assertStringContainsString('entityID="' . Builder::AUDIENCE . '"', $spMetadata);
        self::assertStringContainsString('Location="' . Builder::ACS_URL . '"', $spMetadata);
        self::assertStringContainsString('WantAssertionsSigned="true"', $spMetadata);

        return new class (
            $sp,
            $idp,
            new AuthnRequestFactory($settingsFactory),
            $this->inMemoryStorage(),
            new ResponseValidator($settingsFactory, $this->inMemoryReplayGuard()),
            new SamlIdentityFactory(),
            new MappingEngine()
        ) {
            public function __construct(
                private readonly SpConfig $sp,
                private readonly IdpMetadata $idp,
                private readonly AuthnRequestFactory $requestFactory,
                private readonly SamlRequestStateStorageInterface $storage,
                private readonly ResponseValidator $validator,
                private readonly SamlIdentityFactory $identityFactory,
                private readonly MappingEngine $mappingEngine
            ) {
            }

            public function start(): AuthnRequest
            {
                $request = $this->requestFactory->create($this->sp, $this->idp);
                $this->storage->save($request);
                $url = (array)parse_url($request->getUrl());
                parse_str((string)($url['query'] ?? ''), $query);
                TestCase::assertSame(
                    SamlAcceptanceFlowTest::IDP_SSO_URL,
                    $url['scheme'] . '://' . $url['host'] . $url['path']
                );
                TestCase::assertSame($request->getRelayState(), $query['RelayState'] ?? null);
                TestCase::assertArrayHasKey('SAMLRequest', $query);
                return $request;
            }

            public function acs(string $samlResponse, string $relayState): array
            {
                $state = $relayState !== '' ? $this->storage->consume($relayState) : null;
                $assertion = $this->validator->validate($samlResponse, $this->sp, $this->idp, $state);
                $identity = $this->identityFactory->create($assertion, new AttributeMap());
                return [
                    'identity' => $identity,
                    'roles' => $this->mappingEngine->resolve(
                        $identity->getGroups(),
                        SamlAcceptanceFlowTest::ROLE_RULES,
                        SamlAcceptanceFlowTest::DEFAULT_ROLE
                    ),
                ];
            }
        };
    }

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

    /**
     * Same semantics as DbReplayGuard: the first insert of a (issuer, assertion ID) pair wins.
     */
    private function inMemoryReplayGuard(): SamlReplayGuardInterface
    {
        return new class implements SamlReplayGuardInterface {
            /** @var array<string, int> */
            private array $seen = [];

            public function assertFirstUse(string $issuer, string $assertionId, int $expiresAt): void
            {
                $hash = hash('sha256', $issuer . "\n" . $assertionId);
                if (isset($this->seen[$hash])) {
                    throw new SamlReplayException();
                }
                $this->seen[$hash] = $expiresAt;
            }
        };
    }
}
