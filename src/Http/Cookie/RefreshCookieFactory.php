<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Cookie;

use A3Naumov\JwtAuth\Laravel\Config\RefreshCookieConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Symfony\Component\HttpFoundation\Cookie;

final readonly class RefreshCookieFactory
{
    public function __construct(private RefreshCookieConfig $config)
    {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function create(#[\SensitiveParameter] string $value, int $expiresAt): Cookie
    {
        try {
            return new Cookie(
                name: $this->config->name(),
                value: $value,
                expire: $expiresAt,
                path: $this->config->path(),
                domain: $this->config->domain(),
                secure: $this->config->secure(),
                httpOnly: true,
                sameSite: $this->config->sameSite()->value,
            );
        }
        catch (\InvalidArgumentException $exception) {
            throw new InvalidConfiguration('Could not create the configured JWT refresh cookie.', previous: $exception);
        }
    }
}
