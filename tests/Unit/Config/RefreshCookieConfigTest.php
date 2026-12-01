<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Config;

use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Config\RefreshCookieConfig;
use A3Naumov\JwtAuth\Laravel\Enum\CookieSameSite;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(RefreshCookieConfig::class)]
#[UsesClass(ConfigReader::class)]
final class RefreshCookieConfigTest extends TestCase
{
    public function testSameSiteAcceptsAString(): void
    {
        $config = new RefreshCookieConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['refresh' => ['cookie' => ['same_site' => 'strict']]],
        ])));

        self::assertSame(CookieSameSite::Strict, $config->sameSite());
    }

    public function testSameSiteNoneStillRequiresASecureCookie(): void
    {
        $config = new RefreshCookieConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['refresh' => ['cookie' => [
                'same_site' => CookieSameSite::None,
                'secure' => false,
            ]]],
        ])));
        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('A JWT cookie with SameSite=None must be Secure.');

        $config->sameSite();
    }
}
