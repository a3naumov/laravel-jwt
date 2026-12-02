<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Support;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenConfiguration;
use Illuminate\Config\Repository;

final class TestAccessTokenConfiguration
{
    public const string SECRET = 'YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=';

    /**
     * @param array<string, mixed> $overrides
     */
    public static function create(array $overrides = []): AccessTokenConfiguration
    {
        return new AccessTokenConfiguration(new AccessConfig(new ConfigReader(self::repository($overrides))));
    }

    /**
     * @param array<string, mixed> $overrides
     */
    public static function repository(array $overrides = []): Repository
    {
        return new Repository([
            'jwt-auth' => ['access' => $overrides + [
                'algorithm' => 'HS256',
                'secret' => self::SECRET,
                'issuer' => 'issuer',
                'audience' => 'audience',
                'ttl' => 60,
                'leeway' => 0,
            ]],
        ]);
    }
}
