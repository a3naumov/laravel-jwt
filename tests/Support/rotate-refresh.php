<?php

declare(strict_types=1);

use A3Naumov\JwtAuth\Laravel\Clock\SystemClock;
use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Config\ConfigReader;
use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\InvalidRefreshToken;
use A3Naumov\JwtAuth\Laravel\RefreshSession\DefaultRefreshSessionManager;
use A3Naumov\JwtAuth\Laravel\Repository\DatabaseRefreshSessionRepository;
use A3Naumov\JwtAuth\Laravel\Tests\Support\TestAuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenIssuer;
use Illuminate\Config\Repository;
use Illuminate\Database\Capsule\Manager;
use Illuminate\Hashing\BcryptHasher;

require dirname(__DIR__, 2).'/vendor/autoload.php';

$database = new Manager();
$database->addConnection([
    'driver' => 'sqlite',
    'database' => $argv[1],
    'foreign_key_constraints' => true,
    'busy_timeout' => 10_000,
]);
$connection = $database->getConnection();
$rotationStarted = false;
$connection->beforeExecuting(static function () use (&$rotationStarted): void {
    if (!$rotationStarted) {
        $rotationStarted = true;
        fwrite(STDERR, "rotating\n");
    }
});

$reader = new ConfigReader(new Repository([
    'jwt-auth' => [
        'refresh' => ['sliding' => false],
        'access' => [
            'algorithm' => 'HS256',
            'secret' => base64_encode(str_repeat('a', 32)),
            'issuer' => 'https://api.example.test',
            'audience' => 'https://api.example.test',
            'ttl' => 900,
            'leeway' => 0,
        ],
    ],
]));
$clock = new SystemClock();
$issuer = new AccessTokenIssuer(new AccessTokenConfiguration(new AccessConfig($reader)), $clock);
$repository = new DatabaseRefreshSessionRepository($database->getDatabaseManager());
$manager = new DefaultRefreshSessionManager($repository, new RefreshConfig($reader), $clock, $issuer);
$users = new TestAuthenticatableProvider($connection, new BcryptHasher());

try {
    echo $manager->rotate(stream_get_contents(STDIN), $users)->refreshToken->value;
} catch (InvalidRefreshToken) {
    echo 'rejected';
}
