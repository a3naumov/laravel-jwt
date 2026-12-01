<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Enum;

enum CookieSameSite: string
{
    case Lax = 'lax';
    case Strict = 'strict';
    case None = 'none';
}
