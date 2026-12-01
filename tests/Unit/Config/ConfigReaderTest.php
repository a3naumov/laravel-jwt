<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Config;

use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(ConfigReader::class)]
final class ConfigReaderTest extends TestCase
{
    public function testEnumOptionsAcceptStringsAndEnumCases(): void
    {
        $reader = new ConfigReader(new Repository([
            'algorithm' => 'RS256',
            'algorithm_case' => SigningAlgorithm::HS256,
        ]));

        self::assertSame(SigningAlgorithm::RS256, $reader->enum('algorithm', SigningAlgorithm::class));
        self::assertSame(SigningAlgorithm::HS256, $reader->enum('algorithm_case', SigningAlgorithm::class));
    }

    public function testAnUnsupportedEnumOptionListsTheAllowedValues(): void
    {
        $reader = new ConfigReader(new Repository([
            'jwt-auth' => ['access' => ['algorithm' => 'unknown']],
        ]));
        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('The configuration value "jwt-auth.access.algorithm" must be one of: HS256, RS256.');

        $reader->enum('jwt-auth.access.algorithm', SigningAlgorithm::class);
    }

    public function testNonemptyStringsRejectEmptyValues(): void
    {
        $reader = new ConfigReader(new Repository(['access_token' => '']));
        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('The configuration value "access_token" must be a nonempty string.');

        $reader->nonEmptyString('access_token');
    }
}
