<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Internal;

use A3Naumov\JwtAuth\Laravel\Exception\InvalidRefreshToken;
use A3Naumov\JwtAuth\Laravel\IssuedTokens;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Support\Str;
use Psr\Clock\ClockInterface;

/**
 * @internal
 *
 * @phpstan-type RefreshSessionRow \stdClass&object{
 *     id: string,
 *     subject: non-empty-string,
 *     started_at: int|numeric-string,
 *     expires_at: int|numeric-string,
 *     revoked_at: int|numeric-string|null
 * }
 */
final readonly class RefreshSessions
{
    public function __construct(
        private DatabaseManager $database,
        private Repository $config,
        private ClockInterface $clock,
        private AccessTokens $accessTokens,
    ) {
    }

    /**
     * @param non-empty-string $subject
     */
    public function start(string $subject): IssuedTokens
    {
        $connection = $this->database->connection();

        return $connection->transaction(function () use ($connection, $subject): IssuedTokens {
            $id = (string) Str::uuid();
            $now = $this->clock->now()->getTimestamp();
            $expiresAt = $this->expiration($now, $now);
            $connection->table('jwt_refresh_sessions')->insert([
                'id' => $id,
                'subject' => $subject,
                'started_at' => $now,
                'expires_at' => $expiresAt,
            ]);

            return $this->issue($connection, $id, $subject, $now, $expiresAt);
        }, attempts: 3);
    }

    public function rotate(#[\SensitiveParameter] string $token, UserProvider $users): IssuedTokens
    {
        $digest = $this->digest($token) ?? throw new InvalidRefreshToken();
        $connection = $this->database->connection();
        $issued = $connection->transaction(function () use ($connection, $digest, $users): ?IssuedTokens {
            $session = $this->lockSession($connection, $digest);
            $now = $this->clock->now()->getTimestamp();
            if (null === $session || null !== $session->revoked_at || (int) $session->expires_at <= $now) {
                return null;
            }
            $token = $connection->table('jwt_refresh_tokens')->where('digest', $digest)->lockForUpdate()->first();
            if (null === $token) {
                return null;
            }
            $sessions = $connection->table('jwt_refresh_sessions')->where('id', $session->id);
            if (null !== $token->consumed_at || null === $users->retrieveById($session->subject)) {
                $sessions->update(['revoked_at' => $now]);

                return null;
            }

            $expiresAt = $this->config->get('jwt-auth.refresh.sliding')
                ? $this->expiration((int) $session->started_at, $now)
                : (int) $session->expires_at;
            if ($expiresAt <= $now) {
                $sessions->update(['revoked_at' => $now]);

                return null;
            }

            $connection->table('jwt_refresh_tokens')->where('digest', $digest)->update(['consumed_at' => $now]);
            if ($expiresAt !== (int) $session->expires_at) {
                $sessions->update(['expires_at' => $expiresAt]);
            }

            return $this->issue($connection, $session->id, $session->subject, $now, $expiresAt);
        }, attempts: 3);

        // The revocation must commit before the caller receives the authentication failure.
        return $issued ?? throw new InvalidRefreshToken();
    }

    public function revoke(#[\SensitiveParameter] ?string $token): void
    {
        $digest = $this->digest($token);
        if (null === $digest) {
            return;
        }

        $connection = $this->database->connection();
        $connection->transaction(function () use ($connection, $digest): void {
            $session = $this->lockSession($connection, $digest);
            if (null !== $session && null === $session->revoked_at) {
                $connection->table('jwt_refresh_sessions')->where('id', $session->id)
                    ->update(['revoked_at' => $this->clock->now()->getTimestamp()]);
            }
        }, attempts: 3);
    }

    /**
     * @return RefreshSessionRow|null
     */
    private function lockSession(Connection $connection, string $digest): ?\stdClass
    {
        $sessionId = $connection->table('jwt_refresh_tokens')->select('session_id')->where('digest', $digest);
        $session = $connection->table('jwt_refresh_sessions')->where('id', $sessionId);
        if ('sqlite' === $connection->getDriverName()) {
            // SQLite takes a write lock on the database. Acquire it before reading session state.
            (clone $session)->update(['id' => $connection->raw('id')]);
        }

        /** @var RefreshSessionRow|null $row */
        $row = $session->lockForUpdate()->first();

        return $row;
    }

    private function expiration(int $start, int $now): int
    {
        $ttl = $this->config->get('jwt-auth.refresh.ttl');
        if (!is_int($ttl) || $ttl < 1) {
            throw new \InvalidArgumentException('The refresh TTL must be positive, in whole seconds.');
        }
        if (!$this->config->get('jwt-auth.refresh.sliding')) {
            return $start + $ttl;
        }

        $maxTtl = $this->config->get('jwt-auth.refresh.max_ttl');
        if (!is_int($maxTtl) || $maxTtl < $ttl) {
            throw new \InvalidArgumentException('The sliding refresh maximum TTL must be at least the refresh TTL.');
        }

        return min($now + $ttl, $start + $maxTtl);
    }

    private function digest(#[\SensitiveParameter] ?string $token): ?string
    {
        return null !== $token && preg_match('/\A[0-9a-f]{64}\z/', $token) ? hash('sha256', $token) : null;
    }

    /**
     * @param non-empty-string $subject
     */
    private function issue(Connection $connection, string $sessionId, string $subject, int $now, int $expiresAt): IssuedTokens
    {
        $token = bin2hex(random_bytes(32));
        $connection->table('jwt_refresh_tokens')->insert([
            'digest' => hash('sha256', $token),
            'session_id' => $sessionId,
        ]);
        $access = $this->accessTokens->issue($subject);

        return new IssuedTokens(
            $access->accessToken,
            $access->accessExpiresAt,
            $access->accessTtl,
            $token,
            new \DateTimeImmutable('@'.$expiresAt),
            $expiresAt - $now,
        );
    }
}
