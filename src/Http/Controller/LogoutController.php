<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Controller;

use A3Naumov\JwtAuth\Laravel\Exception\Http\InvalidRefreshRequest;
use A3Naumov\JwtAuth\Laravel\Http\Response\JsonResponseFactory;
use A3Naumov\JwtAuth\Laravel\Http\Transport\RefreshTokenTransport;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;

final readonly class LogoutController
{
    public function __construct(
        private RefreshTokenTransport $transport,
        private TokenManager $tokens,
    ) {
    }

    public function __invoke(Request $request): SymfonyResponse
    {
        try {
            $token = $this->transport->read($request);
            $this->tokens->revoke($token);

            $response = new Response(status: 204, headers: ['Cache-Control' => 'no-store']);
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
