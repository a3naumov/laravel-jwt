<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Repository;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use Illuminate\Database\DatabaseManager;

final readonly class RefreshSessionRepository
{
    private const string TABLE = 'jwt_refresh_sessions';
    private const string TOKEN_TABLE = 'jwt_refresh_tokens';

    public function __construct(
        private DatabaseManager $database,
    ) {
    }

    /**
     * Run the operation with access to a single transaction.
     * Commit normal returns, including null, and roll back if the operation throws.
     *
     * @template T
     *
     * @param \Closure(RefreshSessionTransaction): T $operation
     *
     * @return T
     *
     * @throws InvalidConfiguration
     * @throws RefreshSessionOperationFailed
     * @throws TokenIssuanceFailed
     */
    public function transaction(\Closure $operation): mixed
    {
        try {
            $connection = $this->database->connection();
            $transaction = new RefreshSessionTransaction($connection, self::TABLE, self::TOKEN_TABLE);

            return $connection->transaction(static fn () => $operation($transaction), attempts: 3);
        } catch (InvalidConfiguration|TokenIssuanceFailed $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new RefreshSessionOperationFailed('Could not complete the JWT refresh session transaction.', previous: $exception);
        }
    }

    /**
     * Delete sessions expiring at or before the cutoff and return the number removed.
     *
     * @throws RefreshSessionOperationFailed
     */
    public function deleteExpired(\DateTimeImmutable $cutoff): int
    {
        try {
            return $this->database->connection()->table(self::TABLE)
                ->where('expires_at', '<=', $cutoff->getTimestamp())
                ->delete();
        } catch (\Throwable $exception) {
            throw new RefreshSessionOperationFailed('Could not delete expired JWT refresh sessions.', previous: $exception);
        }
    }
}
