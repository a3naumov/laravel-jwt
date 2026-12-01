<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Controller;

use A3Naumov\JwtAuth\Laravel\Exception\Http\InvalidRefreshRequest;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\InvalidRefreshToken;
use A3Naumov\JwtAuth\Laravel\Http\Response\JsonResponseFactory;
use A3Naumov\JwtAuth\Laravel\Http\Response\TokenResponseFactory;
use A3Naumov\JwtAuth\Laravel\Http\Transport\RefreshTokenTransport;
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
            $token = $this->transport->read($request);

            try {
                $issued = null === $token ? null : $this->tokens->refresh($token);
            }
            catch (InvalidRefreshToken) {
                $issued = null;
            }

            if (null !== $issued) {
                return $this->responses->make($issued);
            }

            $response = JsonResponseFactory::create(['message' => 'Invalid refresh token.'], 401, ['Cache-Control' => 'no-store']);
            $this->transport->clear($response);

            return $response;
        }
        catch (InvalidRefreshRequest $exception) {
            return $exception->render();
        }
        catch (\Throwable $exception) {
            return JsonResponseFactory::serverError($exception);
        }
    }
}
