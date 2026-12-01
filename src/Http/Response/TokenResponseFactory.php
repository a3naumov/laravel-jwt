<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Response;

use A3Naumov\JwtAuth\Laravel\Config\ResponseConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Http\ResponseCreationFailed;
use A3Naumov\JwtAuth\Laravel\Http\Transport\RefreshTokenTransport;
use A3Naumov\JwtAuth\Laravel\Token\IssuedTokens;
use Illuminate\Http\JsonResponse;

final readonly class TokenResponseFactory
{
    public function __construct(
        private ResponseConfig $config,
        private RefreshTokenTransport $transport,
    ) {
    }

    /**
     * @throws InvalidConfiguration
     * @throws ResponseCreationFailed
     */
    public function make(IssuedTokens $tokens): JsonResponse
    {
        $accessToken = $tokens->accessToken;
        $refreshToken = $tokens->refreshToken;

        $fields = [
            [$this->config->accessToken(), $accessToken->value],
            [$this->config->tokenType(), 'Bearer'],
            [$this->config->expiresIn(), $accessToken->ttl],
        ];

        if (null !== $refreshToken) {
            if (!$this->transport->usesCookie()) {
                $fields[] = [$this->config->refreshToken(), $refreshToken->value];
            }
            $fields[] = [$this->config->refreshExpiresIn(), $refreshToken->ttl];
        }
        $payload = [];

        foreach ($fields as [$name, $value]) {
            if (array_key_exists($name, $payload)) {
                throw new InvalidConfiguration('JWT response fields must have distinct, nonempty names.');
            }
            $payload[$name] = $value;
        }

        $response = JsonResponseFactory::create($payload, headers: ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache']);

        if (null !== $refreshToken) {
            $this->transport->write($response, $refreshToken);
        }

        return $response;
    }
}
