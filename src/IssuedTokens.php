<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use DateTimeImmutable;
use SensitiveParameter;

final readonly class IssuedTokens
{
    public function __construct(
        #[SensitiveParameter] public string $accessToken,
        public DateTimeImmutable $accessExpiresAt,
        public int $accessTtl,
        #[SensitiveParameter] public ?string $refreshToken = null,
        public ?DateTimeImmutable $refreshExpiresAt = null,
        public ?int $refreshTtl = null,
    ) {
    }
}
