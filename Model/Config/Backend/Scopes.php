<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Config\Backend;

use Magento\Framework\Phrase;

/**
 * Generic OIDC scopes: stored normalized, space-separated with openid first.
 */
class Scopes extends AbstractGenericOidcValue
{
    /**
     * @inheritDoc
     */
    protected function normalize(string $value): string
    {
        return implode(' ', $this->parser->scopes($value));
    }

    /**
     * @inheritDoc
     */
    protected function errorPhrase(string $message): Phrase
    {
        return __('Scopes: %1', $message);
    }
}
