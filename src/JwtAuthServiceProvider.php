<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel;

use A3Naumov\JwtAuth\Laravel\Clock\SystemClock;
use A3Naumov\JwtAuth\Laravel\Config\GuardConfig;
use A3Naumov\JwtAuth\Laravel\Console\Command\GenerateKeyPair;
use A3Naumov\JwtAuth\Laravel\Console\Command\PruneRefreshSessions;
use A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentialsFactory;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Guard\JwtGuard;
use A3Naumov\JwtAuth\Laravel\Routing\JwtRouteRegistrar;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenConfiguration;
use A3Naumov\JwtAuth\Laravel\Token\Access\AccessTokenVerifier;
use A3Naumov\JwtAuth\Laravel\Token\AuthTokenManager;
use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Container\BindingResolutionException;
use Illuminate\Contracts\Foundation\CachesRoutes;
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
        $this->app->bindIf(TokenManager::class, AuthTokenManager::class);
        $this->app->singleton(AccessTokenConfiguration::class);
    }

    /**
     * @throws BindingResolutionException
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
        $this->commands([GenerateKeyPair::class, PruneRefreshSessions::class]);

        $this->app->make(AuthManager::class)->extend('jwt', self::createGuard(...));

        if (!($this->app instanceof CachesRoutes && $this->app->routesAreCached())) {
            $this->app->make(JwtRouteRegistrar::class)->register();
        }
    }

    /**
     * @throws BindingResolutionException
     * @throws InvalidConfiguration
     */
    private static function createGuard(Application $app, string $name): JwtGuard
    {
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
            $app->make(LoginCredentialsFactory::class),
        );
        $app->refresh('request', $guard, 'setRequest');

        return $guard;
    }
}
