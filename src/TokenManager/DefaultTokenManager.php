<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\TokenManager;

use A3Naumov\JwtAuth\Laravel\Authenticatable;
use A3Naumov\JwtAuth\Laravel\Config\GuardConfig;
use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Auth\UserProviderFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshDisabled;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Guard\JwtGuard;
use A3Naumov\JwtAuth\Laravel\RefreshSession\RefreshSessionManager;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenIssuer;
use A3Naumov\JwtAuth\Laravel\Token\IssuedTokens;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Contracts\Auth\Factory;

final readonly class DefaultTokenManager implements TokenManager
{
    public function __construct(
        private AccessTokenIssuer $accessTokenIssuer,
        private RefreshSessionManager $refreshSessionManager,
        private Factory $auth,
        private GuardConfig $guardConfig,
        private RefreshConfig $refreshConfig,
    ) {
    }

    public function issue(Authenticatable $user): IssuedTokens
    {
        try {
            $identifier = (string) $user->jwtIdentifier();
        } catch (\Throwable $exception) {
            throw new UserProviderFailed('Could not read the JWT user identifier.', previous: $exception);
        }

        if ('' === $identifier) {
            throw new TokenIssuanceFailed('The JWT subject must be a nonempty string or integer user identifier.');
        }

        return $this->refreshConfig->enabled()
            ? $this->refreshSessionManager->start($identifier)
            : new IssuedTokens($this->accessTokenIssuer->issue($identifier));
    }

    public function refresh(#[\SensitiveParameter] string $token): IssuedTokens
    {
        $this->ensureRefreshEnabled();
        $guard = JwtGuard::configured($this->auth, $this->guardConfig);

        return $this->refreshSessionManager->rotate($token, $guard->getProvider());
    }

    public function revoke(#[\SensitiveParameter] ?string $token): void
    {
        $this->ensureRefreshEnabled();
        $this->refreshSessionManager->revoke($token);
    }

    /**
     * @throws RefreshDisabled
     */
    private function ensureRefreshEnabled(): void
    {
        if (!$this->refreshConfig->enabled()) {
            throw new RefreshDisabled();
        }
    }
}
