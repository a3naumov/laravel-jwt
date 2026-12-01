<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Repository;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use Illuminate\Database\DatabaseManager;

final readonly class DatabaseRefreshSessionRepository implements RefreshSessionRepository, TransactionalRefreshSessionRepository
{
    private const string TABLE = 'jwt_refresh_sessions';
    private const string TOKEN_TABLE = 'jwt_refresh_tokens';

    public function __construct(
        private DatabaseManager $database,
    ) {
    }

    public function transaction(\Closure $operation): mixed
    {
        try {
            $connection = $this->database->connection();
            $transaction = new DatabaseRefreshSessionTransaction($connection, self::TABLE, self::TOKEN_TABLE);

            return $connection->transaction(static fn () => $operation($transaction), attempts: 3);
        }
        catch (InvalidConfiguration|TokenIssuanceFailed $exception) {
            throw $exception;
        }
        catch (\Throwable $exception) {
            throw new RefreshSessionOperationFailed('Could not complete the JWT refresh session transaction.', previous: $exception);
        }
    }

    public function deleteExpired(\DateTimeImmutable $cutoff): int
    {
        try {
            return $this->database->connection()->table(self::TABLE)
                ->where('expires_at', '<=', $cutoff->getTimestamp())
                ->delete();
        }
        catch (\Throwable $exception) {
            throw new RefreshSessionOperationFailed('Could not delete expired JWT refresh sessions.', previous: $exception);
        }
    }
}
