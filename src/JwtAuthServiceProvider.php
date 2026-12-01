<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use Illuminate\Support\ServiceProvider;

final class JwtAuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->replaceConfigRecursivelyFrom(__DIR__.'/../config/jwt-auth.php', 'jwt-auth');
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/jwt-auth.php' => $this->app->configPath('jwt-auth.php'),
        ], 'jwt-auth-config');
    }
}
