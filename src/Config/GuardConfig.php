<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Config;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;

final readonly class GuardConfig
{
    public function __construct(private ConfigReader $reader)
    {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function name(): string
    {
        return $this->reader->string('jwt-auth.guard');
    }
}
