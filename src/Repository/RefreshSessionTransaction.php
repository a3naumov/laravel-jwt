<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Repository;

interface RefreshSessionTransaction
{
    /**
     * @param non-empty-string $subject
     */
    public function insertSession(string $id, string $subject, int $startedAt, int $expiresAt): void;

    public function insertToken(string $sessionId, string $digest): void;

    public function lockSession(string $digest): ?StoredRefreshSession;

    /**
     * Return whether the locked token has been consumed, or null if it is missing.
     * Lock the session before calling this method.
     */
    public function lockToken(string $digest): ?bool;

    public function consumeToken(string $digest, int $consumedAt): void;

    public function updateExpiration(string $sessionId, int $expiresAt): void;

    public function revokeSession(string $sessionId, int $revokedAt): void;
}
