<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Config\Backend;

use Magento\Framework\Phrase;

/**
 * Generic OIDC extra authorization params: stored as entered (trimmed) once every line parses.
 */
class ExtraAuthParams extends AbstractGenericOidcValue
{
    /**
     * @inheritDoc
     */
    protected function normalize(string $value): string
    {
        $this->parser->authorizationParams($value);

        return $value;
    }

    /**
     * @inheritDoc
     */
    protected function errorPhrase(string $message): Phrase
    {
        return __('Extra authorization parameters: %1', $message);
    }
}
