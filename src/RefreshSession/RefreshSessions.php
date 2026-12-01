<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\RefreshSession;

use A3Naumov\JwtAuth\Laravel\AccessToken\AccessTokens;
use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\InvalidRefreshToken;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Repository\RefreshSessionTransaction;
use A3Naumov\JwtAuth\Laravel\Repository\TransactionalRefreshSessionRepository;
use A3Naumov\JwtAuth\Laravel\Token\IssuedTokens;
use A3Naumov\JwtAuth\Laravel\Token\RefreshToken;
use Illuminate\Support\Str;
use Psr\Clock\ClockInterface;

final readonly class RefreshSessions
{
    public function __construct(
        private TransactionalRefreshSessionRepository $repository,
        private RefreshConfig $config,
        private ClockInterface $clock,
        private AccessTokens $accessTokens,
    ) {
    }

    /**
     * @param non-empty-string $subject
     *
     * @throws InvalidConfiguration
     * @throws RefreshSessionOperationFailed
     * @throws TokenIssuanceFailed
     */
    public function start(string $subject): IssuedTokens
    {
        return $this->repository->transaction(function (RefreshSessionTransaction $transaction) use ($subject): IssuedTokens {
            $id = (string) Str::uuid();
            $now = $this->clock->now()->getTimestamp();
            $expiresAt = $this->expiration($now, $now);
            $transaction->insertSession($id, $subject, $now, $expiresAt);

            return $this->issue($transaction, $id, $subject, $now, $expiresAt);
        });
    }

    /**
     * @throws InvalidConfiguration
     * @throws InvalidRefreshToken
     * @throws RefreshSessionOperationFailed
     * @throws TokenIssuanceFailed
     */
    public function rotate(#[\SensitiveParameter] string $token, AuthenticatableProvider $users): IssuedTokens
    {
        $digest = $this->digest($token) ?? throw new InvalidRefreshToken();
        $issued = $this->repository->transaction(function (RefreshSessionTransaction $transaction) use ($digest, $users): ?IssuedTokens {
            $session = $transaction->lockSession($digest);
            $now = $this->clock->now()->getTimestamp();

            if (null === $session || null !== $session->revokedAt || $session->expiresAt <= $now) {
                return null;
            }
            $consumed = $transaction->lockToken($digest);

            if (null === $consumed) {
                return null;
            }

            if ($consumed || null === $users->findByIdentifier($session->subject)) {
                $transaction->revokeSession($session->id, $now);

                return null;
            }

            $expiresAt = $this->config->sliding()
                ? $this->expiration($session->startedAt, $now)
                : $session->expiresAt;

            if ($expiresAt <= $now) {
                $transaction->revokeSession($session->id, $now);

                return null;
            }

            $transaction->consumeToken($digest, $now);

            if ($expiresAt !== $session->expiresAt) {
                $transaction->updateExpiration($session->id, $expiresAt);
            }

            return $this->issue($transaction, $session->id, $session->subject, $now, $expiresAt);
        });

        // The revocation must commit before the caller receives the authentication failure.
        return $issued ?? throw new InvalidRefreshToken();
    }

    /**
     * @throws RefreshSessionOperationFailed
     */
    public function revoke(#[\SensitiveParameter] ?string $token): void
    {
        $digest = $this->digest($token);

        if (null === $digest) {
            return;
        }

        try {
            $this->repository->transaction(function (RefreshSessionTransaction $transaction) use ($digest): void {
                $session = $transaction->lockSession($digest);

                if (null !== $session && null === $session->revokedAt) {
                    $transaction->revokeSession($session->id, $this->clock->now()->getTimestamp());
                }
            });
        }
        catch (InvalidConfiguration|TokenIssuanceFailed $exception) {
            throw new RefreshSessionOperationFailed('Could not revoke the JWT refresh session.', previous: $exception);
        }
    }

    /**
     * @throws InvalidConfiguration
     */
    private function expiration(int $start, int $now): int
    {
        $ttl = $this->config->ttl();

        return $this->config->sliding()
            ? min($now + $ttl, $start + $this->config->maxTtl())
            : $start + $ttl;
    }

    private function digest(#[\SensitiveParameter] ?string $token): ?string
    {
        return null !== $token && preg_match('/\A[0-9a-f]{64}\z/', $token) ? hash('sha256', $token) : null;
    }

    /**
     * @param non-empty-string $subject
     *
     * @throws InvalidConfiguration
     * @throws TokenIssuanceFailed
     */
    private function issue(RefreshSessionTransaction $transaction, string $sessionId, string $subject, int $now, int $expiresAt): IssuedTokens
    {
        try {
            $token = bin2hex(random_bytes(32));
            $expiration = new \DateTimeImmutable('@'.$expiresAt);
        }
        catch (\Random\RandomException|\DateMalformedStringException $exception) {
            throw new TokenIssuanceFailed('Could not issue a JWT refresh token.', previous: $exception);
        }
        $transaction->insertToken($sessionId, hash('sha256', $token));

        return new IssuedTokens(
            $this->accessTokens->issue($subject),
            new RefreshToken($token, $expiration, $expiresAt - $now),
        );
    }
}
