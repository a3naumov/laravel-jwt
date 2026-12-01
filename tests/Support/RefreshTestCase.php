<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Support;

abstract class RefreshTestCase extends HttpTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set([
            'jwt-auth.refresh.enabled' => true,
            'jwt-auth.routes.login.enabled' => true,
            'jwt-auth.routes.refresh.enabled' => true,
            'jwt-auth.routes.logout.enabled' => true,
        ]);
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();

        $migration = require __DIR__.'/../../database/migrations/2026_12_01_000000_create_jwt_refresh_tables.php';
        $migration->up();
    }
}
