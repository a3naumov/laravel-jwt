<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use A3Naumov\JwtAuth\Laravel\Exception\Auth\UserProviderFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\InvalidRefreshToken;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshDisabled;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Token\IssuedTokens;

interface TokenManager
{
    /**
     * @throws InvalidConfiguration
     * @throws RefreshSessionOperationFailed
     * @throws TokenIssuanceFailed
     * @throws UserProviderFailed
     */
    public function issue(Authenticatable $user): IssuedTokens;

    /**
     * Rotate the refresh token and return both issued tokens.
     *
     * @throws InvalidConfiguration
     * @throws InvalidRefreshToken           if the refresh token is invalid, expired, revoked or already used
     * @throws RefreshDisabled
     * @throws RefreshSessionOperationFailed
     * @throws TokenIssuanceFailed
     */
    public function refresh(#[\SensitiveParameter] string $token): IssuedTokens;

    /**
     * @throws RefreshDisabled
     * @throws RefreshSessionOperationFailed
     */
    public function revoke(#[\SensitiveParameter] ?string $token): void;
}
