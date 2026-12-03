<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Credentials;

final readonly class LoginCredentials
{
    public function __construct(
        public string $identifierKey,
        public string $identifier,
        #[\SensitiveParameter]
        private string $password,
    ) {
    }

    public function password(): string
    {
        return $this->password;
    }
}
