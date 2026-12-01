<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Config;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;

final readonly class ResponseConfig
{
    public function __construct(private ConfigReader $reader)
    {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function accessToken(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.response.access_token');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function tokenType(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.response.token_type');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function expiresIn(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.response.expires_in');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function refreshToken(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.response.refresh_token');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function refreshExpiresIn(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.response.refresh_expires_in');
    }
}
