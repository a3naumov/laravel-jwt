<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Guard;

use A3Naumov\JwtAuth\Laravel\Authenticatable;
use Illuminate\Contracts\Auth\Authenticatable as LaravelAuthenticatable;

final readonly class LaravelJwtUserAdapter implements LaravelAuthenticatable
{
    public function __construct(
        private Authenticatable $user,
        private string|int $identifier,
    ) {
    }

    public function jwtUser(): Authenticatable
    {
        return $this->user;
    }

    public function getAuthIdentifierName(): string
    {
        return 'id';
    }

    public function getAuthIdentifier(): string|int
    {
        return $this->identifier;
    }

    public function getAuthPasswordName(): string
    {
        return 'password';
    }

    public function getAuthPassword(): string
    {
        return '';
    }

    public function getRememberToken(): ?string
    {
        return null;
    }

    public function setRememberToken(#[\SensitiveParameter] mixed $value): void
    {
    }

    public function getRememberTokenName(): string
    {
        return '';
    }
}
