<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Cookie;

use A3Naumov\JwtAuth\Laravel\Config\RefreshCookieConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Http\InvalidRefreshRequest;
use A3Naumov\JwtAuth\Laravel\Token\RefreshToken;
use Illuminate\Http\Request;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Exception\BadRequestException;
use Symfony\Component\HttpFoundation\Response;

final readonly class RefreshCookieManager
{
    public function __construct(
        private RefreshCookieConfig $config,
        private RefreshCookieFactory $factory,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @throws InvalidConfiguration
     * @throws InvalidRefreshRequest
     */
    public function read(Request $request): ?string
    {
        try {
            $cookies = $request->cookies->all();
        }
        catch (BadRequestException $exception) {
            throw new InvalidRefreshRequest('Could not read the refresh token cookie.', previous: $exception);
        }

        $value = $cookies[$this->config->name()] ?? null;

        return is_string($value) ? $value : null;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function write(Response $response, RefreshToken $token): void
    {
        $expiresAt = $token->expiresAt->getTimestamp();
        $ttl = $this->config->ttl();

        if (null !== $ttl) {
            $expiresAt = min($expiresAt, $this->clock->now()->getTimestamp() + $ttl);
        }

        $response->headers->setCookie($this->factory->create($token->value, $expiresAt));
    }

    /**
     * @throws InvalidConfiguration
     */
    public function clear(Response $response): void
    {
        $response->headers->setCookie($this->factory->create('', 1));
    }
}
