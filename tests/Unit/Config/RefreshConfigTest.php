<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Config;

use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Enum\RefreshTransport;
use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(RefreshConfig::class)]
#[UsesClass(ConfigReader::class)]
final class RefreshConfigTest extends TestCase
{
    public function testTransportAcceptsAnEnumCase(): void
    {
        $config = new RefreshConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['refresh' => ['transport' => RefreshTransport::Cookie]],
        ])));

        self::assertSame(RefreshTransport::Cookie, $config->transport());
    }
}
