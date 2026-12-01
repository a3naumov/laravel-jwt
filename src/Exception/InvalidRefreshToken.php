<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Exception;

final class InvalidRefreshToken extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('Invalid refresh token.');
    }
}
