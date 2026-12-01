<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\JwtAuthServiceProvider;
use A3Naumov\JwtAuth\Laravel\RefreshSessionPruner\RefreshSessionPruner;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Exceptions;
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

    public function testGuardRequiresAPackageUserProviderBinding(): void
    {
        config()->set('auth.guards.private-api', ['driver' => 'jwt', 'provider' => 'users']);

        $this->expectException(InvalidConfiguration::class);
        $this->expectExceptionMessage('Bind AuthenticatableProvider');

        Auth::guard('private-api');
    }

    public function testPruneCommandUsesTheConfiguredPruner(): void
    {
        $pruner = $this->createMock(RefreshSessionPruner::class);
        $pruner->expects(self::once())->method('prune')->willReturn(3);
        $this->app->instance(RefreshSessionPruner::class, $pruner);

        $this->artisan('jwt-auth:prune')->expectsOutput('Removed 3 expired refresh sessions.')->assertSuccessful();
    }

    public function testPruneCommandReportsFailureAndReturnsANonzeroExitCode(): void
    {
        Exceptions::fake();
        $exception = new RefreshSessionOperationFailed('Storage unavailable.');
        $pruner = $this->createMock(RefreshSessionPruner::class);
        $pruner->expects(self::once())->method('prune')->willThrowException($exception);
        $this->app->instance(RefreshSessionPruner::class, $pruner);

        $this->artisan('jwt-auth:prune')
            ->expectsOutput('Could not prune expired JWT refresh sessions.')
            ->assertFailed();

        Exceptions::assertReported(static fn (RefreshSessionOperationFailed $reported): bool => $reported === $exception);
    }
}
