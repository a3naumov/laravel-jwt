<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Config;

use A3Naumov\JwtAuth\Laravel\Enum\CookieSameSite;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;

final readonly class RefreshCookieConfig
{
    public function __construct(private ConfigReader $reader)
    {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function name(): string
    {
        return $this->reader->nonEmptyString('jwt-auth.refresh.cookie.name');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function ttl(): ?int
    {
        $key = 'jwt-auth.refresh.cookie.ttl';

        return null === $this->reader->value($key) ? null : $this->reader->integer($key, min: 1);
    }

    /**
     * @throws InvalidConfiguration
     */
    public function path(): ?string
    {
        return $this->reader->nullableString('jwt-auth.refresh.cookie.path');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function domain(): ?string
    {
        return $this->reader->nullableString('jwt-auth.refresh.cookie.domain');
    }

    /**
     * @throws InvalidConfiguration
     */
    public function secure(): bool
    {
        $secure = $this->reader->value('jwt-auth.refresh.cookie.secure');

        if (!is_bool($secure)) {
            throw new InvalidConfiguration('The JWT cookie Secure flag must be a boolean.');
        }

        return $secure;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function sameSite(): CookieSameSite
    {
        $sameSite = $this->reader->enum('jwt-auth.refresh.cookie.same_site', CookieSameSite::class);

        if (CookieSameSite::None === $sameSite && !$this->secure()) {
            throw new InvalidConfiguration('A JWT cookie with SameSite=None must be Secure.');
        }

        return $sameSite;
    }

    /**
     * @return list<string>
     */
    public function allowedOrigins(): array
    {
        $allowed = $this->reader->value('jwt-auth.refresh.cookie.allowed_origins') ?? [$this->applicationOrigin()];

        return is_array($allowed) ? array_values(array_filter($allowed, 'is_string')) : [];
    }

    private function applicationOrigin(): ?string
    {
        $appUrl = $this->reader->value('app.url');

        if (!is_string($appUrl)) {
            return null;
        }

        $url = parse_url($appUrl);
        $scheme = strtolower($url['scheme'] ?? '');

        if (!in_array($scheme, ['http', 'https'], true) || !isset($url['host'])) {
            return null;
        }

        $port = $url['port'] ?? null;
        $defaultPort = 'https' === $scheme ? 443 : 80;

        return $scheme.'://'.strtolower($url['host']).(null !== $port && $port !== $defaultPort ? ':'.$port : '');
    }
}
