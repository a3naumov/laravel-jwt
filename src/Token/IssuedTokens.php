<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Token;

final readonly class IssuedTokens
{
    public function __construct(
        public AccessToken $accessToken,
        public ?RefreshToken $refreshToken = null,
    ) {
    }
}
