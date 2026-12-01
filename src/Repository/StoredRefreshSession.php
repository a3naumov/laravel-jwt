<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Repository;

final readonly class StoredRefreshSession
{
    /**
     * @param non-empty-string $subject
     */
    public function __construct(
        public string $id,
        public string $subject,
        public int $startedAt,
        public int $expiresAt,
        public ?int $revokedAt,
    ) {
    }
}
