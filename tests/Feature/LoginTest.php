<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature;

use A3Naumov\JwtAuth\Laravel\Tests\Support\HttpTestCase;
use Illuminate\Support\Facades\Hash;
use Orchestra\Testbench\Attributes\DefineEnvironment;

final class LoginTest extends HttpTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('jwt-auth.routes.login.enabled', true);
    }

    public function test_a_user_can_log_in_and_use_the_token_on_a_protected_route(): void
    {
        $user = $this->user();
        $response = $this->postJson('/api/auth/login', [
            'email' => $user->email,
            'password' => 'test-password',
        ])->assertOk()
            ->assertJsonPath('token_type', 'Bearer')
            ->assertJsonPath('expires_in', 900)
            ->assertJsonMissingPath('refresh_token');

        self::assertStringContainsString('no-store', $response->headers->get('Cache-Control'));
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$response->json('access_token')])
            ->assertOk()
            ->assertJsonPath('id', $user->id);
    }

    public function test_invalid_credentials_and_invalid_input_have_distinct_statuses(): void
    {
        $user = $this->user();
        $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'incorrect'])
            ->assertUnauthorized();
        $this->postJson('/api/auth/login', ['email' => 'missing@example.test', 'password' => 'incorrect'])
            ->assertUnauthorized()
            ->assertExactJson(['message' => 'Invalid credentials.']);
        $this->postJson('/api/auth/login', ['email' => ['not a string']])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['email', 'password']);
    }

    #[DefineEnvironment('configureLogin')]
    public function test_the_route_credentials_and_response_fields_can_be_overridden(): void
    {
        $user = $this->user();
        $user->update(['password' => Hash::make(' password with spaces ')]);

        self::assertSame('/custom-login', route('custom.login', absolute: false));
        $this->postJson('/api/auth/login')->assertNotFound();
        $this->postJson('/custom-login', ['login' => $user->email, 'secret' => ' password with spaces '])
            ->assertOk()
            ->assertJsonStructure(['token', 'token_type', 'expires_in'])
            ->assertJsonMissingPath('access_token');

        $this->postJson('/custom-login')->assertTooManyRequests();
    }

    protected function configureLogin($app): void
    {
        $app['config']->set([
            'jwt-auth.routes.login.path' => '/custom-login',
            'jwt-auth.routes.login.name' => 'custom.login',
            'jwt-auth.routes.login.middleware' => ['api', 'throttle:1,1'],
            'jwt-auth.credentials.identifier_field' => 'login',
            'jwt-auth.credentials.password_field' => 'secret',
            'jwt-auth.response.access_token' => 'token',
        ]);
    }
}
