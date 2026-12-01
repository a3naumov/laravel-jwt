<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Config;

use A3Naumov\JwtAuth\Laravel\Enum\RefreshTransport;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;

final readonly class RefreshConfig
{
    public function __construct(private ConfigReader $reader)
    {
    }

    public function enabled(): bool
    {
        return $this->reader->flag('jwt-auth.refresh.enabled');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function transport(): RefreshTransport
    {
        return $this->reader->enum('jwt-auth.refresh.transport', RefreshTransport::class);
    }

    /**
     * @throws InvalidConfiguration
     */
    public function requestField(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.refresh.request_field');
    }

    public function sliding(): bool
    {
        return $this->reader->flag('jwt-auth.refresh.sliding');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function ttl(): int
    {
        return $this->reader->integer('jwt-auth.refresh.ttl', min: 1);
    }

    /**
     * @throws InvalidConfiguration
     */
    public function maxTtl(): int
    {
        return $this->reader->integer('jwt-auth.refresh.max_ttl', min: $this->ttl());
    }
}
