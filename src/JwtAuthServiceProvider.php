<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use A3Naumov\JwtAuth\Laravel\Console\Command\PruneRefreshSessions;
use A3Naumov\JwtAuth\Laravel\Internal\AccessTokens;
use A3Naumov\JwtAuth\Laravel\Internal\JwtGuard;
use A3Naumov\JwtAuth\Laravel\Internal\SystemClock;
use A3Naumov\JwtAuth\Laravel\RefreshSessionPruner\DefaultRefreshSessionPruner;
use A3Naumov\JwtAuth\Laravel\RefreshSessionPruner\RefreshSessionPruner;
use A3Naumov\JwtAuth\Laravel\Repository\DatabaseRefreshSessionRepository;
use A3Naumov\JwtAuth\Laravel\Repository\RefreshSessionRepository;
use A3Naumov\JwtAuth\Laravel\Repository\TransactionalRefreshSessionRepository;
use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\ServiceProvider;
use Psr\Clock\ClockInterface;

final class JwtAuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->replaceConfigRecursivelyFrom(__DIR__.'/../config/jwt-auth.php', 'jwt-auth');

        $this->app->singletonIf(ClockInterface::class, SystemClock::class);
        $this->app->bindIf(RefreshSessionRepository::class, DatabaseRefreshSessionRepository::class);
        $this->app->bindIf(TransactionalRefreshSessionRepository::class, DatabaseRefreshSessionRepository::class);
        $this->app->bindIf(RefreshSessionPruner::class, DefaultRefreshSessionPruner::class);
        $this->app->singleton(AccessTokens::class, static function (Application $app): AccessTokens {
            $config = $app->make(Repository::class);
            $settings = $config->get('jwt-auth.access');
            if (!is_array($settings)) {
                throw new \InvalidArgumentException('JWT access settings must be an array.');
            }
            $settings['issuer'] ??= $config->get('app.url');
            $settings['audience'] ??= $config->get('app.url');

            return AccessTokens::fromConfig($settings, $app->make(ClockInterface::class));
        });
        $this->app->bind(
            JwtGuard::class,
            static fn (Application $app): JwtGuard => JwtGuard::configured($app->make(AuthManager::class), $app->make(Repository::class)),
        );
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/jwt-auth.php' => $this->app->configPath('jwt-auth.php'),
        ], 'jwt-auth-config');
        $this->publishesMigrations([
            __DIR__.'/../database/migrations' => $this->app->databasePath('migrations'),
        ], 'jwt-auth-migrations');
        $this->commands([PruneRefreshSessions::class]);

        $this->app->make(AuthManager::class)->extend('jwt', function (Application $app, string $name, array $config): JwtGuard {
            if ($name !== $app->make(Repository::class)->get('jwt-auth.guard') || !is_string($config['provider'] ?? null)) {
                throw new \InvalidArgumentException('Set jwt-auth.guard to the JWT guard name and configure its user provider.');
            }

            $provider = $app->make(AuthManager::class)->createUserProvider($config['provider']);
            if (null === $provider) {
                throw new \InvalidArgumentException('The JWT guard requires a configured Laravel user provider.');
            }

            $guard = new JwtGuard($app->make(Request::class), $provider, $app->make(AccessTokens::class));
            $app->refresh('request', $guard, 'setRequest');

            return $guard;
        });

        $this->loadRoutesFrom(__DIR__.'/../routes/api.php');
    }
}
