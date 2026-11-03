<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Model\Config\Backend;

use DmLab\SsoCore\Model\Preset\GenericOidcConfigParser;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Phrase;
use Magento\Framework\Registry;

/**
 * Validates a generic OIDC config field through the parser before it is saved; blank is saved empty.
 */
abstract class AbstractGenericOidcValue extends Value
{
    /**
     * @param Context $context
     * @param Registry $registry
     * @param ScopeConfigInterface $config
     * @param TypeListInterface $cacheTypeList
     * @param GenericOidcConfigParser $parser
     * @param AbstractResource|null $resource
     * @param AbstractDb|null $resourceCollection
     * @param array $data
     */
    public function __construct(
        Context $context,
        Registry $registry,
        ScopeConfigInterface $config,
        TypeListInterface $cacheTypeList,
        protected readonly GenericOidcConfigParser $parser,
        ?AbstractResource $resource = null,
        ?AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct($context, $registry, $config, $cacheTypeList, $resource, $resourceCollection, $data);
    }

    /**
     * Validate and normalize the value before it is persisted.
     *
     * @return $this
     * @throws LocalizedException when the parser rejects the value.
     */
    public function beforeSave()
    {
        $value = trim((string)$this->getValue());
        if ($value === '') {
            $this->setValue('');
            return parent::beforeSave();
        }

        try {
            $this->setValue($this->normalize($value));
        } catch (\InvalidArgumentException $e) {
            throw new LocalizedException($this->errorPhrase($e->getMessage()), $e);
        }

        return parent::beforeSave();
    }

    /**
     * Normalized value to store for a trimmed, non-blank input.
     *
     * @param string $value
     * @throws \InvalidArgumentException
     */
    abstract protected function normalize(string $value): string;

    /**
     * Field-prefixed admin error for a parser message.
     *
     * @param string $message
     */
    abstract protected function errorPhrase(string $message): Phrase;
}
