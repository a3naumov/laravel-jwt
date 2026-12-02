<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use A3Naumov\JwtAuth\Laravel\Clock\SystemClock;
use A3Naumov\JwtAuth\Laravel\Config\GuardConfig;
use A3Naumov\JwtAuth\Laravel\Console\Command\PruneRefreshSessions;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Guard\JwtGuard;
use A3Naumov\JwtAuth\Laravel\RefreshSession\DefaultRefreshSessionManager;
use A3Naumov\JwtAuth\Laravel\RefreshSession\DefaultRefreshSessionPruner;
use A3Naumov\JwtAuth\Laravel\RefreshSession\RefreshSessionManager;
use A3Naumov\JwtAuth\Laravel\RefreshSession\RefreshSessionPruner;
use A3Naumov\JwtAuth\Laravel\Repository\DatabaseRefreshSessionRepository;
use A3Naumov\JwtAuth\Laravel\Repository\RefreshSessionRepository;
use A3Naumov\JwtAuth\Laravel\Repository\TransactionalRefreshSessionRepository;
use A3Naumov\JwtAuth\Laravel\Routing\JwtRouteRegistrar;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenVerifier;
use A3Naumov\JwtAuth\Laravel\TokenManager\DefaultTokenManager;
use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Container\BindingResolutionException;
use Illuminate\Contracts\Foundation\CachesRoutes;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\ServiceProvider;
use Psr\Clock\ClockInterface;

final class JwtAuthServiceProvider extends ServiceProvider
{
    /**
     * @throws InvalidConfiguration
     */
    public function register(): void
    {
        try {
            $this->replaceConfigRecursivelyFrom(__DIR__.'/../config/jwt-auth.php', 'jwt-auth');
        } catch (\Throwable $exception) {
            throw new InvalidConfiguration('Could not load the JWT configuration.', previous: $exception);
        }

        $this->app->singletonIf(ClockInterface::class, SystemClock::class);
        $this->app->bindIf(RefreshSessionRepository::class, DatabaseRefreshSessionRepository::class);
        $this->app->bindIf(TransactionalRefreshSessionRepository::class, DatabaseRefreshSessionRepository::class);
        $this->app->bindIf(RefreshSessionManager::class, DefaultRefreshSessionManager::class);
        $this->app->bindIf(RefreshSessionPruner::class, DefaultRefreshSessionPruner::class);
        $this->app->bindIf(TokenManager::class, DefaultTokenManager::class);
        $this->app->singleton(AccessTokenConfiguration::class);
    }

    /**
     * @throws InvalidConfiguration
     */
    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/jwt-auth.php' => $this->app->configPath('jwt-auth.php'),
        ], 'jwt-auth-config');
        $this->publishesMigrations([
            __DIR__.'/../database/migrations' => $this->app->databasePath('migrations'),
        ], 'jwt-auth-migrations');
        $this->commands([PruneRefreshSessions::class]);

        try {
            $this->app->make(AuthManager::class)->extend('jwt', self::createGuard(...));
        } catch (BindingResolutionException $exception) {
            throw new InvalidConfiguration('Could not register the JWT guard.', previous: $exception);
        }

        try {
            if (!($this->app instanceof CachesRoutes && $this->app->routesAreCached())) {
                $this->app->make(JwtRouteRegistrar::class)->register();
            }
        } catch (\Throwable $exception) {
            if ($exception instanceof InvalidConfiguration) {
                throw $exception;
            }

            throw new InvalidConfiguration('Could not register the JWT routes.', previous: $exception);
        }
    }

    /**
     * @throws InvalidConfiguration
     */
    private static function createGuard(Application $app, string $name): JwtGuard
    {
        try {
            if ($name !== $app->make(GuardConfig::class)->name()) {
                throw new InvalidConfiguration('Set jwt-auth.guard to the configured JWT guard name.');
            }

            if (!$app->bound(AuthenticatableProvider::class)) {
                throw new InvalidConfiguration('Bind AuthenticatableProvider to a JWT user provider in the application container.');
            }

            $guard = new JwtGuard(
                $app->make(Request::class),
                $app->make(AuthenticatableProvider::class),
                $app->make(AccessTokenVerifier::class),
            );
            $app->refresh('request', $guard, 'setRequest');

            return $guard;
        } catch (InvalidConfiguration $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new InvalidConfiguration('Could not create the JWT guard.', previous: $exception);
        }
    }
}
