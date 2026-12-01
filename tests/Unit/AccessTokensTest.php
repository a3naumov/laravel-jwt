<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit;

use A3Naumov\JwtAuth\Laravel\Internal\AccessTokens;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestClock;
use PHPUnit\Framework\TestCase;

final class AccessTokensTest extends TestCase
{
    private const array SETTINGS = [
        'algorithm' => 'HS256',
        'secret' => 'YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=',
        'issuer' => 'issuer',
        'audience' => 'audience',
        'ttl' => 60,
        'leeway' => 0,
    ];

    public function testSignatureIssuerAudienceAndTimeAreValidated(): void
    {
        $clock = new TestClock(new \DateTimeImmutable('2026-12-01T12:00:00Z'));
        $tokens = AccessTokens::fromConfig(self::SETTINGS, $clock);
        $issued = $tokens->issue('0');

        self::assertSame('0', $tokens->subject($issued->accessToken));
        foreach ([
            'secret' => base64_encode(str_repeat('b', 32)),
            'issuer' => 'other-issuer',
            'audience' => 'other-audience',
        ] as $key => $value) {
            $different = AccessTokens::fromConfig([$key => $value] + self::SETTINGS, $clock);
            self::assertNull($different->subject($issued->accessToken));
        }
        self::assertNull($tokens->subject('bad.token.value'));
        $clock->current = $clock->current->modify('-1 second');
        self::assertNull($tokens->subject($issued->accessToken));
        $clock->current = $issued->accessExpiresAt;
        self::assertNull($tokens->subject($issued->accessToken));
    }

    public function testAShortHmacKeyIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        AccessTokens::fromConfig(['secret' => base64_encode('short')] + self::SETTINGS, new TestClock(new \DateTimeImmutable()));
    }

    public function testRsaSigningAndVerification(): void
    {
        $privatePath = tempnam(sys_get_temp_dir(), 'jwt-private-');
        $publicPath = tempnam(sys_get_temp_dir(), 'jwt-public-');
        try {
            $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
            self::assertTrue(openssl_pkey_export_to_file($key, $privatePath, 'passphrase'));
            file_put_contents($publicPath, openssl_pkey_get_details($key)['key']);

            $tokens = AccessTokens::fromConfig([
                'algorithm' => 'RS256',
                'private_key' => $privatePath,
                'public_key' => $publicPath,
                'passphrase' => 'passphrase',
            ] + self::SETTINGS, new TestClock(new \DateTimeImmutable()));

            self::assertSame('uuid', $tokens->subject($tokens->issue('uuid')->accessToken));
        } finally {
            unlink($privatePath);
            unlink($publicPath);
        }
    }
}
