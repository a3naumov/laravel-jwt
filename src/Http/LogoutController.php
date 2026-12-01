<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

final readonly class LogoutController
{
    public function __construct(
        private RefreshTokenTransport $transport,
        private TokenManager $tokens,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        $this->tokens->revoke($this->transport->read($request));

        $response = new Response(status: 204, headers: ['Cache-Control' => 'no-store']);
        $this->transport->clear($response);

        return $response;
    }
}
