<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Enum;

enum SigningAlgorithm: string
{
    case HS256 = 'HS256';
    case RS256 = 'RS256';
}
