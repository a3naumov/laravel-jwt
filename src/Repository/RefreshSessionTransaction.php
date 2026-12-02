<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Repository;

use Illuminate\Database\Connection;

final readonly class RefreshSessionTransaction
{
    public function __construct(
        private Connection $connection,
        private string $sessionTable,
        private string $tokenTable,
    ) {
    }

    /**
     * @param non-empty-string $subject
     */
    public function insertSession(string $id, string $subject, int $startedAt, int $expiresAt): void
    {
        $this->connection->table($this->sessionTable)->insert([
            'id' => $id,
            'subject' => $subject,
            'started_at' => $startedAt,
            'expires_at' => $expiresAt,
        ]);
    }

    public function insertToken(string $sessionId, string $digest): void
    {
        $this->connection->table($this->tokenTable)->insert([
            'digest' => $digest,
            'session_id' => $sessionId,
        ]);
    }

    public function lockSession(string $digest): ?StoredRefreshSession
    {
        $sessionId = $this->connection->table($this->tokenTable)->select('session_id')->where('digest', $digest);
        $session = $this->connection->table($this->sessionTable)->where('id', $sessionId);

        if ('sqlite' === $this->connection->getDriverName()) {
            // SQLite takes a write lock on the database. Acquire it before reading session state.
            (clone $session)->update(['id' => $this->connection->raw('id')]);
        }

        /** @var (\stdClass&object{
         *     id: string,
         *     subject: non-empty-string,
         *     started_at: int|numeric-string,
         *     expires_at: int|numeric-string,
         *     revoked_at: int|numeric-string|null
         * })|null $row
         */
        $row = $session->lockForUpdate()->first();

        return null === $row ? null : new StoredRefreshSession(
            $row->id,
            $row->subject,
            (int) $row->started_at,
            (int) $row->expires_at,
            null === $row->revoked_at ? null : (int) $row->revoked_at,
        );
    }

    /**
     * Return whether the locked token has been consumed, or null if it is missing.
     * Lock the session before calling this method.
     */
    public function lockToken(string $digest): ?bool
    {
        $token = $this->connection->table($this->tokenTable)->where('digest', $digest)->lockForUpdate()->first();

        return null === $token ? null : null !== $token->consumed_at;
    }

    public function consumeToken(string $digest, int $consumedAt): void
    {
        $this->connection->table($this->tokenTable)->where('digest', $digest)->update(['consumed_at' => $consumedAt]);
    }

    public function updateExpiration(string $sessionId, int $expiresAt): void
    {
        $this->connection->table($this->sessionTable)->where('id', $sessionId)->update(['expires_at' => $expiresAt]);
    }

    public function revokeSession(string $sessionId, int $revokedAt): void
    {
        $this->connection->table($this->sessionTable)->where('id', $sessionId)->update(['revoked_at' => $revokedAt]);
    }
}
