<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Token;

final readonly class AccessToken
{
    public function __construct(
        #[\SensitiveParameter] public string $value,
        public \DateTimeImmutable $expiresAt,
        public int $ttl,
    ) {
    }
}
