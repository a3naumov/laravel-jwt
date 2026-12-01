<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Enum;

enum RefreshTransport: string
{
    case Json = 'json';
    case Cookie = 'cookie';
}
