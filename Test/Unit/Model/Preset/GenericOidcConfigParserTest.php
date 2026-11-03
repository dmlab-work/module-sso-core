<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Preset;

use DmLab\SsoCore\Model\Oidc\UrlPolicy;
use DmLab\SsoCore\Model\Preset\GenericOidcConfigParser;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class GenericOidcConfigParserTest extends TestCase
{
    /**
     * @var GenericOidcConfigParser
     */
    private GenericOidcConfigParser $parser;

    protected function setUp(): void
    {
        $this->parser = new GenericOidcConfigParser(new UrlPolicy());
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function discoveryUrlProvider(): array
    {
        $kc = 'https://kc.example/realms/shop/.well-known/openid-configuration';

        return [
            'issuer without trailing slash' => ['https://kc.example/realms/shop', $kc],
            'issuer with trailing slash' => ['https://kc.example/realms/shop/', $kc],
            'multiple trailing slashes' => ['https://kc.example/realms/shop///', $kc],
            'surrounding whitespace' => ["  https://kc.example/realms/shop \n", $kc],
            'host only' => ['https://idp.example', 'https://idp.example/.well-known/openid-configuration'],
            'auth0 style' => ['https://t.auth0.com/', 'https://t.auth0.com/.well-known/openid-configuration'],
            'full discovery url kept' => [$kc, $kc],
            'full discovery url with trailing slash' => [$kc . '/', $kc],
            'loopback localhost' => [
                'http://localhost:8080/realms/x',
                'http://localhost:8080/realms/x/.well-known/openid-configuration',
            ],
            'loopback ipv4' => ['http://127.0.0.1', 'http://127.0.0.1/.well-known/openid-configuration'],
            'loopback ipv6' => ['http://[::1]:8080', 'http://[::1]:8080/.well-known/openid-configuration'],
            'https localhost' => ['https://localhost', 'https://localhost/.well-known/openid-configuration'],
        ];
    }

    #[DataProvider('discoveryUrlProvider')]
    public function testDiscoveryUrl(string $issuer, string $expected): void
    {
        self::assertSame($expected, $this->parser->discoveryUrl($issuer));
    }

    public function testIssuerWithAndWithoutTrailingSlashGiveSameUrl(): void
    {
        self::assertSame(
            $this->parser->discoveryUrl('https://kc.example/realms/shop'),
            $this->parser->discoveryUrl('https://kc.example/realms/shop/')
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function invalidIssuerProvider(): array
    {
        $absolute = 'The OIDC issuer URL must be an absolute URL.';
        $https = 'The OIDC issuer URL must use https (http is allowed only for localhost).';
        $clean = 'The OIDC issuer URL must not contain a query string, fragment or credentials.';

        return [
            'blank' => ['', 'The OIDC issuer URL is not configured.'],
            'whitespace' => ["  \n", 'The OIDC issuer URL is not configured.'],
            'schemeless' => ['kc.example/realms/x', $absolute],
            'relative' => ['/realms/x', $absolute],
            'scheme without host' => ['https:///realms/x', $absolute],
            'remote http' => ['http://kc.example', $https],
            'ftp' => ['ftp://kc.example/realms/x', $https],
            'subdomain of localhost' => ['http://foo.localhost', $https],
            'query string' => ['https://kc.example/realms/x?a=b', $clean],
            'empty query' => ['https://kc.example/realms/x?', $clean],
            'fragment' => ['https://kc.example/realms/x#frag', $clean],
            'credentials' => ['https://user:pass@kc.example/realms/x', $clean],
            'user only' => ['https://localhost@evil.example', $clean],
            'loopback credentials' => ['http://user:pass@localhost:8080', $clean],
            'discovery without well-known' => [
                'https://kc.example/realms/x/openid-configuration',
                'A full OIDC discovery URL must end with /.well-known/openid-configuration.',
            ],
        ];
    }

    #[DataProvider('invalidIssuerProvider')]
    public function testInvalidIssuerRejected(string $issuer, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->parser->discoveryUrl($issuer);
    }

    /**
     * @return array<string, array{string|null, string[]}>
     */
    public static function scopesProvider(): array
    {
        return [
            'space separated' => ['openid profile email groups', ['openid', 'profile', 'email', 'groups']],
            'comma separated' => ['openid,profile, email', ['openid', 'profile', 'email']],
            'newline separated' => ["openid\nprofile\r\nemail", ['openid', 'profile', 'email']],
            'duplicates' => ['openid profile profile email openid', ['openid', 'profile', 'email']],
            'missing openid' => ['profile email', ['openid', 'profile', 'email']],
            'misplaced openid' => ['profile openid email', ['openid', 'profile', 'email']],
            'urn scope' => ['openid api://shop/read', ['openid', 'api://shop/read']],
            'null' => [null, ['openid', 'profile', 'email']],
            'blank' => ['   ', ['openid', 'profile', 'email']],
            'separators only' => [' , ,', ['openid', 'profile', 'email']],
        ];
    }

    /**
     * @param string|null $raw
     * @param string[] $expected
     */
    #[DataProvider('scopesProvider')]
    public function testScopes(?string $raw, array $expected): void
    {
        self::assertSame($expected, $this->parser->scopes($raw));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function invalidScopeProvider(): array
    {
        return [
            'double quote' => ['openid pro"file', 'pro"file'],
            'backslash' => ['openid pro\\file', 'pro\\file'],
            'non ascii' => ['openid prüfile', 'prüfile'],
        ];
    }

    #[DataProvider('invalidScopeProvider')]
    public function testInvalidScopeRejected(string $raw, string $token): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage(sprintf('Invalid OIDC scope "%s".', $token));

        $this->parser->scopes($raw);
    }

    public function testGroupsClaim(): void
    {
        self::assertNull($this->parser->groupsClaim(null));
        self::assertNull($this->parser->groupsClaim(''));
        self::assertNull($this->parser->groupsClaim('   '));
        self::assertSame('roles', $this->parser->groupsClaim(' roles '));
    }

    public function testDisplayName(): void
    {
        self::assertSame('SSO', $this->parser->displayName(null));
        self::assertSame('SSO', $this->parser->displayName('  '));
        self::assertSame('Keycloak', $this->parser->displayName(' Keycloak '));
    }

    /**
     * @return array<string, array{string|null, array<string,string>}>
     */
    public static function authorizationParamsProvider(): array
    {
        return [
            'null' => [null, []],
            'blank' => [" \n ", []],
            'single' => ['prompt=select_account', ['prompt' => 'select_account']],
            'equals inside value' => ['audience=a=b', ['audience' => 'a=b']],
            'trimmed sides' => ['  prompt = login  ', ['prompt' => 'login']],
            'comments and blank lines' => [
                "# Keycloak\n\nprompt=login\n  # hint\nkc_idp_hint=google\n",
                ['prompt' => 'login', 'kc_idp_hint' => 'google'],
            ],
            'crlf' => ["prompt=login\r\nacr_values=mfa", ['prompt' => 'login', 'acr_values' => 'mfa']],
            'dotted and dashed key' => ['ext.login-hint_x=1', ['ext.login-hint_x' => '1']],
        ];
    }

    /**
     * @param string|null $raw
     * @param array<string,string> $expected
     */
    #[DataProvider('authorizationParamsProvider')]
    public function testAuthorizationParams(?string $raw, array $expected): void
    {
        self::assertSame($expected, $this->parser->authorizationParams($raw));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function invalidAuthorizationParamsProvider(): array
    {
        return [
            'line without equals' => ["prompt=login\n\nselect_account", 'Line 3 is not key=value.'],
            'empty key' => ['=login', 'Parameter name "" is invalid.'],
            'invalid key chars' => ['pro mpt=login', 'Parameter name "pro mpt" is invalid.'],
            'bracket key' => ['a[]=b', 'Parameter name "a[]" is invalid.'],
            'empty value' => ['prompt= ', 'Parameter "prompt" has no value.'],
            'reserved scope' => ['scope=openid', 'Parameter "scope" is reserved.'],
            'reserved redirect_uri' => ['redirect_uri=https://evil.example', 'Parameter "redirect_uri" is reserved.'],
            'reserved max_age' => ['max_age=0', 'Parameter "max_age" is reserved.'],
            'reserved request_uri' => ['request_uri=urn:x', 'Parameter "request_uri" is reserved.'],
            'reserved response_mode' => ['response_mode=form_post', 'Parameter "response_mode" is reserved.'],
            'duplicate key' => ["prompt=login\nprompt=consent", 'Parameter "prompt" is set twice.'],
        ];
    }

    #[DataProvider('invalidAuthorizationParamsProvider')]
    public function testInvalidAuthorizationParamsRejected(string $raw, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->parser->authorizationParams($raw);
    }

    public function testReservedMatchIsExact(): void
    {
        self::assertSame(['Scope' => 'x'], $this->parser->authorizationParams('Scope=x'));
    }
}
