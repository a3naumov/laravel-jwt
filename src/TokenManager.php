<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use A3Naumov\JwtAuth\Laravel\Internal\AccessTokens;
use A3Naumov\JwtAuth\Laravel\Internal\JwtGuard;
use A3Naumov\JwtAuth\Laravel\Internal\RefreshSessions;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory;
use Illuminate\Contracts\Config\Repository;
use InvalidArgumentException;
use LogicException;
use SensitiveParameter;

final readonly class TokenManager
{
    public function __construct(
        private AccessTokens $accessTokens,
        private RefreshSessions $refreshSessions,
        private Factory $auth,
        private Repository $config,
    ) {
    }

    public function issue(Authenticatable $user): IssuedTokens
    {
        $identifier = $user->getAuthIdentifier();
        if ((!is_int($identifier) && !is_string($identifier)) || (string) $identifier === '') {
            throw new InvalidArgumentException('The JWT subject must be a nonempty string or integer user identifier.');
        }

        return $this->config->get('jwt-auth.refresh.enabled')
            ? $this->refreshSessions->start((string) $identifier)
            : $this->accessTokens->issue((string) $identifier);
    }

    public function refresh(#[SensitiveParameter] string $token): IssuedTokens
    {
        $this->ensureRefreshEnabled();
        $guard = JwtGuard::configured($this->auth, $this->config);

        return $this->refreshSessions->rotate($token, $guard->getProvider());
    }

    public function revoke(#[SensitiveParameter] ?string $token): void
    {
        $this->ensureRefreshEnabled();
        $this->refreshSessions->revoke($token);
    }

    private function ensureRefreshEnabled(): void
    {
        if (!$this->config->get('jwt-auth.refresh.enabled')) {
            throw new LogicException('JWT refresh is disabled.');
        }
    }
}
