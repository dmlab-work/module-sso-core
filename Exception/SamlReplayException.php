<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Exception;

/**
 * Thrown when a SAML assertion is presented a second time.
 */
class SamlReplayException extends SamlResponseException
{
    public const REASON = 'replayed';

    /**
     * @param string $message log detail
     * @param \Throwable|null $previous
     */
    public function __construct(string $message = 'SAML assertion was already used.', ?\Throwable $previous = null)
    {
        parent::__construct(self::REASON, $message, $previous);
    }
}
