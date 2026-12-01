<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\RefreshSession;

use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\InvalidRefreshToken;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Token\IssuedTokens;

interface RefreshSessionManager
{
    /**
     * @param non-empty-string $subject
     *
     * @throws InvalidConfiguration
     * @throws RefreshSessionOperationFailed
     * @throws TokenIssuanceFailed
     */
    public function start(string $subject): IssuedTokens;

    /**
     * @throws InvalidConfiguration
     * @throws InvalidRefreshToken
     * @throws RefreshSessionOperationFailed
     * @throws TokenIssuanceFailed
     */
    public function rotate(#[\SensitiveParameter] string $token, AuthenticatableProvider $users): IssuedTokens;

    /**
     * @throws RefreshSessionOperationFailed
     */
    public function revoke(#[\SensitiveParameter] ?string $token): void;
}
