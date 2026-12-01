<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Config;

use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Config\ResponseConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(ResponseConfig::class)]
#[UsesClass(ConfigReader::class)]
final class ResponseConfigTest extends TestCase
{
    public function testResponseNamesAreReadIndividually(): void
    {
        $config = new ResponseConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['response' => ['access_token' => 'token', 'refresh_token' => '']],
        ])));

        self::assertSame('token', $config->accessToken());
        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('The configuration value "jwt-auth.response.refresh_token" must be a nonempty string.');

        $config->refreshToken();
    }
}
