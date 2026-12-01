<?php

declare(strict_types=1);

use A3Naumov\JwtAuth\Laravel\Exception\InvalidRefreshToken;
use A3Naumov\JwtAuth\Laravel\Internal\AccessTokens;
use A3Naumov\JwtAuth\Laravel\Internal\RefreshSessions;
use A3Naumov\JwtAuth\Laravel\Internal\SystemClock;
use A3Naumov\JwtAuth\Laravel\Tests\Support\Postgres;
use Illuminate\Auth\DatabaseUserProvider;
use Illuminate\Config\Repository;
use Illuminate\Database\Capsule\Manager;
use Illuminate\Hashing\BcryptHasher;

require dirname(__DIR__, 2).'/vendor/autoload.php';

$database = new Manager();
$database->addConnection(Postgres::connection($argv[1], $argv[1].'-rotate'));
$config = new Repository(['jwt-auth' => ['refresh' => ['sliding' => false]]]);
$clock = new SystemClock();
$access = AccessTokens::fromConfig([
    'algorithm' => 'HS256',
    'secret' => base64_encode(str_repeat('a', 32)),
    'issuer' => 'https://api.example.test',
    'audience' => 'https://api.example.test',
    'ttl' => 900,
    'leeway' => 0,
], $clock);
$sessions = new RefreshSessions($database->getDatabaseManager(), $config, $clock, $access);
$users = new DatabaseUserProvider($database->getConnection(), new BcryptHasher(), 'users');

try {
    echo $sessions->rotate(stream_get_contents(STDIN), $users)->refreshToken;
} catch (InvalidRefreshToken) {
    echo 'rejected';
}
