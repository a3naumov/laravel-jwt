<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Support;

final class Postgres
{
    public static function connection(string $schema, string $applicationName): array
    {
        return [
            'driver' => 'pgsql',
            'host' => getenv('JWT_TEST_PGSQL_HOST'),
            'port' => getenv('JWT_TEST_PGSQL_PORT') ?: 5432,
            'database' => getenv('JWT_TEST_PGSQL_DATABASE') ?: 'jwt_test',
            'username' => getenv('JWT_TEST_PGSQL_USERNAME') ?: 'jwt_test',
            'password' => getenv('JWT_TEST_PGSQL_PASSWORD') ?: '',
            'charset' => 'utf8',
            'search_path' => $schema,
            'application_name' => $applicationName,
        ];
    }
}
