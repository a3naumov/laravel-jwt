<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Exception\Refresh;

use A3Naumov\JwtAuth\Laravel\Exception\JwtAuthException;

final class RefreshDisabled extends JwtAuthException
{
    public function __construct()
    {
        parent::__construct('JWT refresh is disabled.');
    }
}
