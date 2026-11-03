<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Exception;

/**
 * Thrown when a SAML response must be rejected. The message is safe to log, not to show.
 */
class SamlResponseException extends \RuntimeException
{
    /**
     * @param string $reason stable machine code, e.g. `invalid_signature`
     * @param string $message log detail
     * @param \Throwable|null $previous
     */
    public function __construct(
        private readonly string $reason,
        string $message = '',
        ?\Throwable $previous = null
    ) {
        parent::__construct($message !== '' ? $message : $reason, 0, $previous);
    }

    /**
     * Stable machine-readable rejection code.
     *
     * @return string
     */
    public function getReason(): string
    {
        return $this->reason;
    }
}
