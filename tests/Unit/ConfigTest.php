<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Config\CredentialsConfig;
use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Config\RefreshCookieConfig;
use A3Naumov\JwtAuth\Laravel\Config\ResponseConfig;
use A3Naumov\JwtAuth\Laravel\Enum\CookieSameSite;
use A3Naumov\JwtAuth\Laravel\Enum\RefreshTransport;
use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Illuminate\Config\Repository;
use PHPUnit\Framework\TestCase;

final class ConfigTest extends TestCase
{
    public function testCredentialsRequireDistinctLoginAndPasswordFields(): void
    {
        $config = new CredentialsConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['credentials' => [
                'identifier_field' => 'login',
                'identifier_key' => 'email',
                'password_field' => 'login',
            ]],
        ])));

        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('JWT credential field names must be distinct top-level fields.');

        $config->passwordField();
    }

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

    public function testEnumOptionsAcceptStringsAndEnumCases(): void
    {
        $reader = new ConfigReader(new Repository([
            'jwt-auth' => [
                'access' => ['algorithm' => 'RS256'],
                'refresh' => [
                    'transport' => RefreshTransport::Cookie,
                    'cookie' => ['same_site' => 'strict'],
                ],
            ],
        ]));

        self::assertSame(SigningAlgorithm::RS256, new AccessConfig($reader)->algorithm());
        self::assertSame(RefreshTransport::Cookie, new RefreshConfig($reader)->transport());
        self::assertSame(CookieSameSite::Strict, new RefreshCookieConfig($reader)->sameSite());
    }

    public function testAnUnsupportedEnumOptionListsTheAllowedValues(): void
    {
        $reader = new ConfigReader(new Repository([
            'jwt-auth' => ['access' => ['algorithm' => 'unknown']],
        ]));

        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('The configuration value "jwt-auth.access.algorithm" must be one of: HS256, RS256.');

        new AccessConfig($reader)->algorithm();
    }

    public function testSameSiteNoneStillRequiresASecureCookie(): void
    {
        $reader = new ConfigReader(new Repository([
            'jwt-auth' => ['refresh' => ['cookie' => [
                'same_site' => CookieSameSite::None,
                'secure' => false,
            ]]],
        ]));

        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('A JWT cookie with SameSite=None must be Secure.');

        new RefreshCookieConfig($reader)->sameSite();
    }
}
