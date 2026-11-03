<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\SsoCore\Test\Unit\Model\Config\Backend;

use DmLab\SsoCore\Model\Config\Backend\AbstractGenericOidcValue;
use DmLab\SsoCore\Model\Oidc\UrlPolicy;
use DmLab\SsoCore\Model\Preset\GenericOidcConfigParser;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Event\ManagerInterface;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;
use PHPUnit\Framework\TestCase;

abstract class BackendModelTestCase extends TestCase
{
    /**
     * @return class-string<AbstractGenericOidcValue>
     */
    abstract protected function modelClass(): string;

    protected function saved(string $value): string
    {
        $model = $this->model();
        $model->setValue($value);
        $model->beforeSave();

        return $model->getValue();
    }

    protected function assertRejected(string $value, string $message): void
    {
        $model = $this->model();
        $model->setValue($value);

        try {
            $model->beforeSave();
            self::fail('Expected LocalizedException');
        } catch (LocalizedException $e) {
            self::assertSame($message, $e->getMessage());
            self::assertInstanceOf(\InvalidArgumentException::class, $e->getPrevious());
        }
    }

    private function model(): AbstractGenericOidcValue
    {
        $context = $this->createStub(Context::class);
        $context->method('getEventDispatcher')->willReturn($this->createStub(ManagerInterface::class));
        $class = $this->modelClass();

        return new $class(
            $context,
            $this->createStub(Registry::class),
            $this->createStub(ScopeConfigInterface::class),
            $this->createStub(TypeListInterface::class),
            new GenericOidcConfigParser(new UrlPolicy()),
            $this->createStub(AbstractResource::class),
            $this->createStub(AbstractDb::class),
            []
        );
    }
}
