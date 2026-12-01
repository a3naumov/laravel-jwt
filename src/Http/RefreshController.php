<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

use A3Naumov\JwtAuth\Laravel\Exception\InvalidRefreshToken;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final readonly class RefreshController
{
    public function __construct(
        private RefreshTokenTransport $transport,
        private TokenManager $tokens,
        private TokenResponseFactory $responses,
    ) {
    }

    public function __invoke(Request $request): JsonResponse
    {
        try {
            $token = $this->transport->read($request) ?? throw new InvalidRefreshToken();
            $issued = $this->tokens->refresh($token);
        } catch (InvalidRefreshToken) {
            $response = new JsonResponse(['message' => 'Invalid refresh token.'], 401, ['Cache-Control' => 'no-store']);
            $this->transport->clear($response);

            return $response;
        }

        return $this->responses->make($issued);
    }
}
