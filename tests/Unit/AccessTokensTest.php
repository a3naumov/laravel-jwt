<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit;

use A3Naumov\JwtAuth\Laravel\AccessToken\AccessTokens;
use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestClock;
use Illuminate\Config\Repository;
use Lcobucci\JWT\Encoding\CannotEncodeContent;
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
        $tokens = new AccessTokens($this->accessConfig(), $clock);
        $issued = $tokens->issue('0');

        self::assertSame('0', $tokens->subject($issued->value));

        foreach ([
            'secret' => base64_encode(str_repeat('b', 32)),
            'issuer' => 'other-issuer',
            'audience' => 'other-audience',
        ] as $key => $value) {
            $different = new AccessTokens($this->accessConfig([$key => $value]), $clock);
            self::assertNull($different->subject($issued->value));
        }
        self::assertNull($tokens->subject('bad.token.value'));
        $clock->current = $clock->current->modify('-1 second');
        self::assertNull($tokens->subject($issued->value));
        $clock->current = $issued->expiresAt;
        self::assertNull($tokens->subject($issued->value));
    }

    public function testAShortHmacKeyIsRejected(): void
    {
        $this->expectException(InvalidConfiguration::class);

        $this->accessConfig(['secret' => base64_encode('short')])->secret();
    }

    public function testJwtEncodingFailureIsExposedAsAPackageException(): void
    {
        $tokens = new AccessTokens($this->accessConfig(), new TestClock(new \DateTimeImmutable()));

        try {
            $tokens->issue("\xFF");
            self::fail('Expected JWT issuance to fail.');
        }
        catch (TokenIssuanceFailed $exception) {
            self::assertInstanceOf(CannotEncodeContent::class, $exception->getPrevious());
        }
    }

    public function testRsaSigningAndVerification(): void
    {
        $privatePath = tempnam(sys_get_temp_dir(), 'jwt-private-');
        $publicPath = tempnam(sys_get_temp_dir(), 'jwt-public-');

        try {
            $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
            self::assertTrue(openssl_pkey_export_to_file($key, $privatePath, 'passphrase'));
            file_put_contents($publicPath, openssl_pkey_get_details($key)['key']);

            $config = $this->accessConfig([
                'algorithm' => 'RS256',
                'private_key' => $privatePath,
                'public_key' => $publicPath,
                'passphrase' => 'passphrase',
            ]);
            $tokens = new AccessTokens($config, new TestClock(new \DateTimeImmutable()));

            self::assertSame('uuid', $tokens->subject($tokens->issue('uuid')->value));
        }
        finally {
            unlink($privatePath);
            unlink($publicPath);
        }
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function accessConfig(array $overrides = []): AccessConfig
    {
        return new AccessConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['access' => $overrides + self::SETTINGS],
        ])));
    }
}
