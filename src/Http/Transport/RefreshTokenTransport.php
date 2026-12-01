<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Transport;

use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Enum\RefreshTransport;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Http\InvalidRefreshRequest;
use A3Naumov\JwtAuth\Laravel\Http\Cookie\RefreshCookieManager;
use A3Naumov\JwtAuth\Laravel\Token\RefreshToken;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final readonly class RefreshTokenTransport
{
    public function __construct(
        private RefreshConfig $refreshConfig,
        private RefreshCookieManager $cookies,
    ) {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function usesCookie(): bool
    {
        return RefreshTransport::Cookie === $this->refreshConfig->transport();
    }

    /**
     * @throws InvalidConfiguration
     * @throws InvalidRefreshRequest
     */
    public function read(Request $request): ?string
    {
        if ($this->usesCookie()) {
            return $this->cookies->read($request);
        }

        $field = $this->refreshConfig->requestField();
        $data = $request->isJson() ? json_decode($request->getContent(), associative: true) : null;
        $value = is_array($data) ? ($data[$field] ?? null) : null;

        return is_string($value) ? $value : null;
    }

    /**
     * @throws InvalidConfiguration
     */
    public function write(Response $response, RefreshToken $token): void
    {
        if ($this->usesCookie()) {
            $this->cookies->write($response, $token);
        }
    }

    /**
     * @throws InvalidConfiguration
     */
    public function clear(Response $response): void
    {
        if ($this->usesCookie()) {
            $this->cookies->clear($response);
        }
    }
}
