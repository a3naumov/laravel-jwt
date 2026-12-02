<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Token\Access;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestAccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestClock;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenIssuer;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenVerifier;
use A3Naumov\JwtAuth\Laravel\Token\AccessToken;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(AccessTokenConfiguration::class)]
#[UsesClass(AccessConfig::class)]
#[UsesClass(ConfigReader::class)]
#[UsesClass(AccessTokenIssuer::class)]
#[UsesClass(AccessTokenVerifier::class)]
#[UsesClass(AccessToken::class)]
final class AccessTokenConfigurationTest extends TestCase
{
    public function testItLoadsAndCachesTheJwtConfigurationOnFirstUse(): void
    {
        $repository = TestAccessTokenConfiguration::repository(['issuer' => 'original']);
        $configuration = new AccessTokenConfiguration(new AccessConfig(new ConfigReader($repository)));

        $repository->set('jwt-auth.access.issuer', 'updated');
        self::assertSame('updated', $configuration->issuer());
        $jwt = $configuration->jwt();

        $repository->set('jwt-auth.access.issuer', 'changed-again');
        $repository->set('jwt-auth.access.secret', 'invalid-secret');
        self::assertSame($jwt, $configuration->jwt());
        self::assertSame('updated', $configuration->issuer());
    }

    public function testRsaSigningAndVerification(): void
    {
        $privatePath = tempnam(sys_get_temp_dir(), 'jwt-private-');
        $publicPath = tempnam(sys_get_temp_dir(), 'jwt-public-');

        try {
            $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
            self::assertTrue(openssl_pkey_export_to_file($key, $privatePath, 'passphrase'));
            file_put_contents($publicPath, openssl_pkey_get_details($key)['key']);

            $configuration = TestAccessTokenConfiguration::create([
                'algorithm' => 'RS256',
                'private_key' => $privatePath,
                'public_key' => $publicPath,
                'passphrase' => 'passphrase',
            ]);
            $clock = new TestClock(new \DateTimeImmutable());
            $issuer = new AccessTokenIssuer($configuration, $clock);
            $verifier = new AccessTokenVerifier($configuration, $clock);

            self::assertSame('uuid', $verifier->verifiedSubject($issuer->issue('uuid')->value));
        } finally {
            unlink($privatePath);
            unlink($publicPath);
        }
    }

    #[TestWith(['missing'], 'unreadable path')]
    #[TestWith(['empty'], 'unusable PEM')]
    #[TestWith(['mismatched'], 'different RSA key')]
    public function testRsaRejectsInvalidPublicKeys(string $keyType): void
    {
        $privatePath = tempnam(sys_get_temp_dir(), 'jwt-private-');
        $publicPath = tempnam(sys_get_temp_dir(), 'jwt-public-');
        self::assertIsString($privatePath);
        self::assertIsString($publicPath);

        try {
            $options = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048];
            $privateKey = openssl_pkey_new($options);
            self::assertTrue(openssl_pkey_export_to_file($privateKey, $privatePath));

            $expectedMessage = match ($keyType) {
                'missing' => 'must point to a readable PEM file.',
                'empty' => 'Could not load the JWT signing and verification keys.',
                'mismatched' => 'require a matching RSA key pair',
            };

            if ('missing' === $keyType) {
                unlink($publicPath);
            }

            if ('mismatched' === $keyType) {
                $publicKey = openssl_pkey_new($options);
                file_put_contents($publicPath, openssl_pkey_get_details($publicKey)['key']);
            }

            $configuration = TestAccessTokenConfiguration::create([
                'algorithm' => 'RS256',
                'private_key' => $privatePath,
                'public_key' => $publicPath,
            ]);

            $this->expectException(InvalidConfiguration::class);
            $this->expectExceptionMessage($expectedMessage);
            $configuration->jwt();
        } finally {
            unlink($privatePath);

            if (is_file($publicPath)) {
                unlink($publicPath);
            }
        }
    }
}
