<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Saml\Fixture;

/**
 * Runtime-generated RSA-2048 key + self-signed certificate pairs, cached per process (no keys committed).
 */
class KeyMaterial
{
    public const IDP = 'idp';
    public const IDP_ROLLOVER = 'idp-rollover';
    public const SP = 'sp';
    public const ATTACKER = 'attacker';

    private const NAMES = [self::IDP, self::IDP_ROLLOVER, self::SP, self::ATTACKER];

    /**
     * @var array<string, array{key: string, cert: string}>
     */
    private static array $pairs = [];

    /**
     * PEM private key.
     *
     * @param string $name
     * @return string
     */
    public static function privateKey(string $name): string
    {
        return self::pair($name)['key'];
    }

    /**
     * PEM certificate.
     *
     * @param string $name
     * @return string
     */
    public static function certificate(string $name): string
    {
        return self::pair($name)['cert'];
    }

    /**
     * Base64 DER certificate without PEM armour (the metadata `X509Certificate` form).
     *
     * @param string $name
     * @return string
     */
    public static function certificateBase64(string $name): string
    {
        return (string)preg_replace('/-----[A-Z ]+-----|\s+/', '', self::certificate($name));
    }

    /**
     * Generate (once) and return the named pair.
     *
     * @param string $name
     * @return array{key: string, cert: string}
     */
    private static function pair(string $name): array
    {
        if (!in_array($name, self::NAMES, true)) {
            throw new \InvalidArgumentException('Unknown key material: ' . $name);
        }
        if (!isset(self::$pairs[$name])) {
            $config = ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'digest_alg' => 'sha256'];
            $key = openssl_pkey_new($config);
            $csr = openssl_csr_new(['commonName' => 'dmlab-test-' . $name], $key, $config);
            $cert = openssl_csr_sign($csr, null, $key, 36500, $config, random_int(1, PHP_INT_MAX));
            if ($key === false || $csr === false || $cert === false) {
                throw new \RuntimeException('OpenSSL key generation failed: ' . openssl_error_string());
            }
            openssl_pkey_export($key, $keyPem, null, $config);
            openssl_x509_export($cert, $certPem);
            self::$pairs[$name] = ['key' => $keyPem, 'cert' => $certPem];
        }
        return self::$pairs[$name];
    }
}
