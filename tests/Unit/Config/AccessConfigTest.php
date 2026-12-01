<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Config;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(AccessConfig::class)]
#[UsesClass(ConfigReader::class)]
final class AccessConfigTest extends TestCase
{
    public function testSigningAlgorithmAcceptsAString(): void
    {
        $config = new AccessConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['access' => ['algorithm' => 'RS256']],
        ])));

        self::assertSame(SigningAlgorithm::RS256, $config->algorithm());
    }

    public function testAShortHmacKeyIsRejected(): void
    {
        $config = new AccessConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['access' => ['secret' => base64_encode('short')]],
        ])));
        $this->expectException(InvalidConfiguration::class);

        $config->secret();
    }

    public function testPublicKeyMustPointToAReadableFile(): void
    {
        $config = new AccessConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['access' => ['public_key' => __DIR__.'/missing-public-key.pem']],
        ])));
        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('must point to a readable PEM file.');

        $config->publicKeyPath();
    }

    #[TestWith([null, ''], 'no passphrase')]
    #[TestWith(['passphrase', 'passphrase'], 'explicit passphrase')]
    public function testRsaKeyPathsAndPassphraseAreReadFromTheirSettings(?string $passphrase, string $expectedPassphrase): void
    {
        $privatePath = tempnam(sys_get_temp_dir(), 'jwt-private-');
        $publicPath = tempnam(sys_get_temp_dir(), 'jwt-public-');
        self::assertIsString($privatePath);
        self::assertIsString($publicPath);

        try {
            $config = new AccessConfig(new ConfigReader(new Repository([
                'jwt-auth' => ['access' => [
                    'private_key' => $privatePath,
                    'public_key' => $publicPath,
                    'passphrase' => $passphrase,
                ]],
            ])));

            self::assertSame($privatePath, $config->privateKeyPath());
            self::assertSame($publicPath, $config->publicKeyPath());
            self::assertSame($expectedPassphrase, $config->passphrase());
        }
        finally {
            unlink($privatePath);
            unlink($publicPath);
        }
    }
}
