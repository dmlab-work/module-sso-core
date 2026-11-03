<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Saml;

/**
 * Builds schema-valid SP metadata XML for the product's metadata endpoint.
 */
class SpMetadataBuilder
{
    /**
     * @param SettingsFactory $settingsFactory
     */
    public function __construct(
        private readonly SettingsFactory $settingsFactory
    ) {
    }

    /**
     * Build SP metadata; `$validUntil` defaults to the library's two days from now.
     *
     * @param SpConfig $sp
     * @param int|null $validUntil Unix timestamp
     * @throws \RuntimeException
     */
    public function build(SpConfig $sp, ?int $validUntil = null): string
    {
        $previous = libxml_use_internal_errors(true);
        try {
            $settings = $this->settingsFactory->createForSp($sp);
            // Signing and encryption KeyDescriptors whenever an SP certificate is configured.
            $xml = $settings->getSPMetadata(true, $validUntil);
            $errors = $settings->validateMetadata($xml);
        } catch (\Exception $e) {
            throw new \RuntimeException('SAML SP metadata cannot be built: ' . $e->getMessage(), 0, $e);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
        if ($errors !== []) {
            throw new \RuntimeException('SAML SP metadata is invalid: ' . implode(', ', $errors));
        }

        return $xml;
    }
}
