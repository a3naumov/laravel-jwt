<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Credentials;

use A3Naumov\JwtAuth\Laravel\Config\CredentialsConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;

final readonly class LoginCredentialsFactory
{
    public function __construct(private CredentialsConfig $config)
    {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function create(string $identifier, #[\SensitiveParameter] string $password): LoginCredentials
    {
        return new LoginCredentials($this->config->identifierKey(), $identifier, $password);
    }

    /**
     * @param array<array-key, mixed> $credentials
     *
     * @throws InvalidConfiguration
     */
    public function fromArray(#[\SensitiveParameter] array $credentials): ?LoginCredentials
    {
        $password = $credentials['password'] ?? null;

        if (!is_string($password)) {
            return null;
        }

        $identifierKey = $this->config->identifierKey();
        $identifier = $credentials[$identifierKey] ?? null;

        return is_string($identifier) ? new LoginCredentials($identifierKey, $identifier, $password) : null;
    }
}
