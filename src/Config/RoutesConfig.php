<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Config;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;

final readonly class RoutesConfig
{
    private const array DEFAULT_LIMITS = ['login' => 10, 'refresh' => 60, 'logout' => 60];

    public function __construct(private ConfigReader $reader)
    {
    }

    public function enabled(string $route): bool
    {
        return $this->reader->flag("jwt-auth.routes.$route.enabled");
    }

    /**
     * @throws InvalidConfiguration
     */
    public function path(string $route): string
    {
        return $this->reader->string("jwt-auth.routes.$route.path");
    }

    /**
     * @throws InvalidConfiguration
     */
    public function name(string $route): string
    {
        return $this->reader->string("jwt-auth.routes.$route.name");
    }

    /**
     * @return array<array-key, mixed>|string
     *
     * @throws InvalidConfiguration
     */
    public function middleware(string $route): array|string
    {
        $middleware = $this->reader->value("jwt-auth.routes.$route.middleware");

        if (null === $middleware) {
            $limit = self::DEFAULT_LIMITS[$route] ?? throw new InvalidConfiguration("Unknown JWT route \"$route\".");

            return ['api', "throttle:$limit,1,jwt-auth.$route:"];
        }

        if (!is_string($middleware) && !is_array($middleware)) {
            throw new InvalidConfiguration('JWT route middleware must be an array or string.');
        }

        return $middleware;
    }
}
