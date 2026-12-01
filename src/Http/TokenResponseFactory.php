<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

use A3Naumov\JwtAuth\Laravel\IssuedTokens;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\JsonResponse;

final readonly class TokenResponseFactory
{
    public function __construct(
        private Repository $config,
        private RefreshTokenTransport $transport,
    ) {
    }

    public function make(IssuedTokens $tokens): JsonResponse
    {
        $names = $this->config->get('jwt-auth.response');
        if (!is_array($names)) {
            throw new \InvalidArgumentException('JWT response settings must be an array.');
        }

        $values = [
            'access_token' => $tokens->accessToken,
            'token_type' => 'Bearer',
            'expires_in' => $tokens->accessTtl,
        ];
        if (null !== $tokens->refreshToken) {
            if (!$this->transport->usesCookie()) {
                $values['refresh_token'] = $tokens->refreshToken;
            }
            $values['refresh_expires_in'] = $tokens->refreshTtl;
        }
        $payload = [];
        foreach ($values as $key => $value) {
            $name = $names[$key] ?? null;
            if (!is_string($name) || '' === $name || array_key_exists($name, $payload)) {
                throw new \InvalidArgumentException('JWT response fields must have distinct, nonempty names.');
            }

            $payload[$name] = $value;
        }

        $response = new JsonResponse($payload, headers: ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache']);
        $this->transport->write($response, $tokens);

        return $response;
    }
}
