<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

interface Authenticatable
{
    /**
     * Return a stable identifier for the JWT subject.
     */
    public function jwtIdentifier(): string|int;
}
