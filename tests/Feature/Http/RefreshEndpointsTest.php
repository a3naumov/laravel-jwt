<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Http;

use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\Attributes\DefineEnvironment;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class RefreshEndpointsTest extends RefreshTestCase
{
    public function testRefreshAndLogoutHandleStorageFailures(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $body = ['refresh_token' => $issued->refreshToken->value];
        Schema::drop('jwt_refresh_tokens');
        $this->withoutExceptionHandling();
        Exceptions::fake();

        foreach (['refresh', 'logout'] as $action) {
            $this->postJson('/api/auth/'.$action, $body)
                ->assertInternalServerError()
                ->assertExactJson(['message' => 'Server Error']);
        }

        Exceptions::assertReported(RefreshSessionOperationFailed::class);
        Exceptions::assertReportedCount(2);
    }

    public function testJsonRefreshIgnoresCookies(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());

        $this->withCredentials()->withUnencryptedCookie('jwt_refresh', $issued->refreshToken->value)
            ->postJson('/api/auth/refresh')->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $issued->refreshToken->value])->assertOk()
            ->assertCookieMissing('jwt_refresh');
    }

    public function testDefaultRefreshRequestsDoNotConsumeTheLoginLimit(): void
    {
        for ($attempt = 0; $attempt < 10; ++$attempt) {
            $this->postJson('/api/auth/refresh')->assertUnauthorized();
        }

        $user = $this->user();
        $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'test-password'])
            ->assertOk();
    }

    #[DefineEnvironment('customRefreshPaths')]
    public function testRefreshParametersAndRoutesAreIndependentlyConfigurable(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $this->postJson('/api/auth/refresh')->assertNotFound();
        $this->postJson('/api/auth/logout')->assertNotFound();
        $this->postJson('/renew', ['refresh_token' => $issued->refreshToken->value])->assertUnauthorized();
        $this->postJson('/renew', ['refresh' => $issued->refreshToken->value])->assertOk()
            ->assertJsonStructure(['refreshValue'])
            ->assertJsonMissingPath('refresh_token');
    }

    protected function customRefreshPaths($app): void
    {
        $app->booting(static function ($app): void {
            $app['config']->set([
                'jwt-auth.routes.refresh.path' => '/renew',
                'jwt-auth.routes.logout.enabled' => false,
                'jwt-auth.refresh.request_field' => 'refresh',
                'jwt-auth.response.refresh_token' => 'refreshValue',
            ]);
        });
    }
}
