<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Support;

use A3Naumov\JwtAuth\Laravel\Authenticatable;

final readonly class TestCustomer implements Authenticatable
{
    public function __construct(
        public string $id,
        public string $email,
    ) {
    }

    public function jwtIdentifier(): string
    {
        return $this->id;
    }
}
