<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature;

use A3Naumov\JwtAuth\Laravel\JwtAuthServiceProvider;
use Illuminate\Foundation\Application;
use Illuminate\Support\ServiceProvider;
use Orchestra\Testbench\TestCase;

final class PackageTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [JwtAuthServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('jwt-auth.guard', 'private-api');
    }

    public function test_it_boots_and_publishes_configuration_without_overriding_host_values(): void
    {
        self::assertInstanceOf(Application::class, $this->app);
        self::assertSame('private-api', config('jwt-auth.guard'));
        self::assertContains(
            $this->app->configPath('jwt-auth.php'),
            ServiceProvider::pathsToPublish(JwtAuthServiceProvider::class, 'jwt-auth-config'),
        );
    }

    public function test_login_is_not_registered_by_default(): void
    {
        $this->postJson('/api/auth/login')->assertNotFound();
    }
}
