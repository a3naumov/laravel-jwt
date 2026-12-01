<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature;

use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Support\Facades\DB;
use Orchestra\Testbench\Attributes\DefineEnvironment;

final class RefreshTest extends RefreshTestCase
{
    public function test_json_refresh_rotates_the_token_and_repeat_use_revokes_its_session(): void
    {
        $user = $this->user();
        $login = $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'test-password'])
            ->assertOk()
            ->assertCookieMissing('jwt_refresh')
            ->assertJsonPath('refresh_expires_in', 1_209_600);
        $first = $login->json('refresh_token');
        self::assertSame(hash('sha256', $first), DB::table('jwt_refresh_tokens')->value('digest'));
        $secondSession = app(TokenManager::class)->issue($user);

        $this->clock->current = $this->clock->current->modify('+60 seconds');
        $rotated = $this->postJson('/api/auth/refresh', ['refresh_token' => $first])
            ->assertOk()
            ->assertJsonPath('refresh_expires_in', 1_209_540);
        $second = $rotated->json('refresh_token');
        self::assertNotSame($first, $second);
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$rotated->json('access_token')])
            ->assertOk();

        $this->postJson('/api/auth/refresh', ['refresh_token' => $first])->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $second])->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $secondSession->refreshToken])->assertOk();
    }

    public function test_logout_is_idempotent_and_leaves_the_access_token_valid_until_expiration(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $body = ['refresh_token' => $issued->refreshToken];

        $this->postJson('/api/auth/logout', $body)->assertNoContent();
        $this->postJson('/api/auth/logout', $body)->assertNoContent();
        $this->postJson('/api/auth/refresh', $body)->assertUnauthorized();
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken])->assertOk();
    }

    public function test_sliding_expiration_is_capped_and_pruning_removes_the_history(): void
    {
        config()->set([
            'jwt-auth.refresh.ttl' => 60,
            'jwt-auth.refresh.sliding' => true,
            'jwt-auth.refresh.max_ttl' => 90,
        ]);
        $issued = app(TokenManager::class)->issue($this->user());
        $this->clock->current = $this->clock->current->modify('+50 seconds');

        $rotated = $this->postJson('/api/auth/refresh', ['refresh_token' => $issued->refreshToken])
            ->assertOk()->assertJsonPath('refresh_expires_in', 40);
        $this->clock->current = $this->clock->current->modify('+40 seconds');
        $this->postJson('/api/auth/refresh', ['refresh_token' => $rotated->json('refresh_token')])
            ->assertUnauthorized();

        $this->artisan('jwt-auth:prune')->expectsOutput('Removed 1 expired refresh sessions.')->assertSuccessful();
        $this->assertDatabaseCount('jwt_refresh_sessions', 0);
        $this->assertDatabaseCount('jwt_refresh_tokens', 0);
    }

    public function test_missing_or_deleted_users_cannot_refresh(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);
        $user->delete();

        $this->postJson('/api/auth/refresh')->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $issued->refreshToken])->assertUnauthorized();
        self::assertNotNull(DB::table('jwt_refresh_sessions')->value('revoked_at'));
    }

    public function test_json_refresh_ignores_cookies(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());

        $this->withCredentials()->withUnencryptedCookie('jwt_refresh', $issued->refreshToken)
            ->postJson('/api/auth/refresh')->assertUnauthorized();
        $this->postJson('/api/auth/refresh', ['refresh_token' => $issued->refreshToken])->assertOk()
            ->assertCookieMissing('jwt_refresh');
    }

    public function test_default_refresh_requests_do_not_consume_the_login_limit(): void
    {
        for ($attempt = 0; $attempt < 10; $attempt++) {
            $this->postJson('/api/auth/refresh')->assertUnauthorized();
        }

        $user = $this->user();
        $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'test-password'])
            ->assertOk();
    }

    #[DefineEnvironment('customRefreshPaths')]
    public function test_refresh_parameters_and_routes_are_independently_configurable(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $this->postJson('/api/auth/refresh')->assertNotFound();
        $this->postJson('/api/auth/logout')->assertNotFound();
        $this->postJson('/renew', ['refresh_token' => $issued->refreshToken])->assertUnauthorized();
        $this->postJson('/renew', ['refresh' => $issued->refreshToken])->assertOk()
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
