<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Unit\Config;

use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Config\CredentialsConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Small;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

#[Small]
#[CoversClass(CredentialsConfig::class)]
#[UsesClass(ConfigReader::class)]
final class CredentialsConfigTest extends TestCase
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

    public function testIdentifierKeyMustDifferFromTheConfiguredPasswordField(): void
    {
        $config = new CredentialsConfig(new ConfigReader(new Repository([
            'jwt-auth' => ['credentials' => [
                'identifier_field' => 'login',
                'identifier_key' => 'secret',
                'password_field' => 'secret',
            ]],
        ])));

        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('The JWT credential identifier key must differ from the password key.');

        $config->identifierKey();
    }
}
