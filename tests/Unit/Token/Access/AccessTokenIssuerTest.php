<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Token\Access;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestAccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestClock;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenIssuer;
use A3Naumov\JwtAuth\Laravel\Token\AccessToken;
use Lcobucci\JWT\Encoding\CannotEncodeContent;
use Lcobucci\JWT\UnencryptedToken;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(AccessTokenIssuer::class)]
#[UsesClass(AccessTokenConfiguration::class)]
#[UsesClass(AccessConfig::class)]
#[UsesClass(ConfigReader::class)]
#[UsesClass(AccessToken::class)]
final class AccessTokenIssuerTest extends TestCase
{
    public function testItIssuesAnAccessTokenWithTheConfiguredClaimsAndLifetime(): void
    {
        $now = new \DateTimeImmutable('2026-12-01T12:00:00.123456Z');
        $configuration = TestAccessTokenConfiguration::create();
        $issuer = new AccessTokenIssuer($configuration, new TestClock($now));

        $issued = $issuer->issue('0');
        $parsed = $configuration->jwt()->parser()->parse($issued->value);

        self::assertInstanceOf(UnencryptedToken::class, $parsed);
        self::assertSame('jwt-auth-access+jwt', $parsed->headers()->get('typ'));
        self::assertSame('0', $parsed->claims()->get('sub'));
        self::assertSame('issuer', $parsed->claims()->get('iss'));
        self::assertSame(['audience'], $parsed->claims()->get('aud'));
        self::assertEquals($now->setTimestamp($now->getTimestamp()), $parsed->claims()->get('iat'));
        self::assertEquals($parsed->claims()->get('iat'), $parsed->claims()->get('nbf'));
        self::assertEquals(new \DateTimeImmutable('2026-12-01T12:01:00Z'), $issued->expiresAt);
        self::assertEquals($issued->expiresAt, $parsed->claims()->get('exp'));
        self::assertSame(60, $issued->ttl);
    }

    public function testJwtEncodingFailureIsExposedAsAPackageException(): void
    {
        $issuer = new AccessTokenIssuer(TestAccessTokenConfiguration::create(), new TestClock(new \DateTimeImmutable()));

        try {
            $issuer->issue("\xFF");
            self::fail('Expected JWT issuance to fail.');
        } catch (TokenIssuanceFailed $exception) {
            self::assertInstanceOf(CannotEncodeContent::class, $exception->getPrevious());
        }
    }
}
