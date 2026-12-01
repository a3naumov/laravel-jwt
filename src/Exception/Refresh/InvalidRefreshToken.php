<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Exception\Refresh;

use A3Naumov\JwtAuth\Laravel\Exception\JwtAuthException;

final class InvalidRefreshToken extends JwtAuthException
{
    public function __construct()
    {
        parent::__construct('Invalid refresh token.');
    }
}
