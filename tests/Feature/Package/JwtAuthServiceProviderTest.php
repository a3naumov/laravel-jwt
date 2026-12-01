<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Package;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\JwtAuthServiceProvider;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\ServiceProvider;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class JwtAuthServiceProviderTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [JwtAuthServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('jwt-auth.guard', 'private-api');
    }

    public function testItBootsAndPublishesConfigurationWithoutOverridingHostValues(): void
    {
        self::assertInstanceOf(Application::class, $this->app);
        self::assertSame('private-api', config('jwt-auth.guard'));
        self::assertContains(
            $this->app->configPath('jwt-auth.php'),
            ServiceProvider::pathsToPublish(JwtAuthServiceProvider::class, 'jwt-auth-config'),
        );
    }

    public function testLoginIsNotRegisteredByDefault(): void
    {
        $this->postJson('/api/auth/login')->assertNotFound();
    }

    public function testItSkipsRouteRegistrationWhenRoutesAreCached(): void
    {
        self::assertInstanceOf(Application::class, $this->app);
        $this->app->instance('routes.cached', true);
        $this->app['config']->set('jwt-auth.routes.login.enabled', true);

        new JwtAuthServiceProvider($this->app)->boot();

        $this->postJson('/api/auth/login')->assertNotFound();
    }

    public function testGuardRequiresAPackageUserProviderBinding(): void
    {
        config()->set('auth.guards.private-api', ['driver' => 'jwt', 'provider' => 'users']);

        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('Bind AuthenticatableProvider');

        Auth::guard('private-api');
    }
}
