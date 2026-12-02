<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Token\Access;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestAccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestClock;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenVerifier;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(AccessTokenVerifier::class)]
#[UsesClass(AccessTokenConfiguration::class)]
#[UsesClass(AccessConfig::class)]
#[UsesClass(ConfigReader::class)]
final class AccessTokenVerifierTest extends TestCase
{
    public function testSignatureIssuerAudienceAndTimeAreValidated(): void
    {
        $now = new \DateTimeImmutable('2026-12-01T12:00:00Z');
        $clock = new TestClock($now);
        $verifier = new AccessTokenVerifier(TestAccessTokenConfiguration::create(), $clock);
        $encoded = $this->encodedToken($now, 'jwt-auth-access+jwt', '0');

        self::assertSame('0', $verifier->verifiedSubject($encoded));

        foreach ([
            'secret' => base64_encode(str_repeat('b', 32)),
            'issuer' => 'other-issuer',
            'audience' => 'other-audience',
        ] as $key => $value) {
            $different = new AccessTokenVerifier(TestAccessTokenConfiguration::create([$key => $value]), $clock);
            self::assertNull($different->verifiedSubject($encoded));
        }
        self::assertNull($verifier->verifiedSubject(''));
        self::assertNull($verifier->verifiedSubject('bad.token.value'));
        $clock->current = $now->modify('-1 second');
        self::assertNull($verifier->verifiedSubject($encoded));
        $clock->current = $now->modify('+1 minute');
        self::assertNull($verifier->verifiedSubject($encoded));
    }

    #[TestWith(['jwt-auth-access+jwt', 'customer', 'customer'], 'valid access token')]
    #[TestWith(['JWT', 'customer', null], 'non-access token type')]
    #[TestWith(['jwt-auth-access+jwt', '', null], 'empty subject')]
    public function testTokenMustHaveTheAccessTypeAndANonemptySubject(string $type, string $subject, ?string $expectedSubject): void
    {
        $now = new \DateTimeImmutable('2026-12-01T12:00:00Z');
        $verifier = new AccessTokenVerifier(TestAccessTokenConfiguration::create(), new TestClock($now));

        self::assertSame($expectedSubject, $verifier->verifiedSubject($this->encodedToken($now, $type, $subject)));
    }

    private function encodedToken(\DateTimeImmutable $now, string $type, string $subject): string
    {
        $key = InMemory::base64Encoded(TestAccessTokenConfiguration::SECRET);
        $jwt = Configuration::forSymmetricSigner(new Sha256(), $key);

        return $jwt->builder()
            ->withHeader('typ', $type)
            ->issuedBy('issuer')
            ->permittedFor('audience')
            ->relatedTo($subject)
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->modify('+1 minute'))
            ->getToken($jwt->signer(), $key)
            ->toString();
    }
}
