<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentials;
use A3Naumov\JwtAuth\Laravel\Exception\Auth\UserProviderFailed;

interface AuthenticatableProvider
{
    /**
     * Find the user by the identifier stored as a string in the token.
     *
     * @throws UserProviderFailed
     */
    public function findByIdentifier(string $identifier): ?Authenticatable;

    /**
     * Verify credentials and update the password hash if requested and needed.
     *
     * @throws UserProviderFailed
     */
    public function verifyCredentials(#[\SensitiveParameter] LoginCredentials $credentials, bool $rehashPassword = false): ?Authenticatable;
}
