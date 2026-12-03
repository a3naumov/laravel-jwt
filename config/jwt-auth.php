<?php

declare(strict_types=1);

use A3Naumov\JwtAuth\Laravel\Enum\CookieSameSite;
use A3Naumov\JwtAuth\Laravel\Enum\RefreshTransport;
use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;

return [
    'guard' => 'jwt',

    'access' => [
        'algorithm' => env('JWT_AUTH_ALGORITHM', SigningAlgorithm::RS256->value),
        'secret' => env('JWT_AUTH_SECRET'),
        'private_key' => env('JWT_AUTH_PRIVATE_KEY', storage_path('app/private/jwt/private.pem')),
        'public_key' => env('JWT_AUTH_PUBLIC_KEY', storage_path('app/private/jwt/public.pem')),
        'passphrase' => env('JWT_AUTH_KEY_PASSPHRASE'),
        'issuer' => env('JWT_AUTH_ISSUER'),
        'audience' => env('JWT_AUTH_AUDIENCE'),
        'ttl' => 900, // seconds
        'leeway' => 0, // seconds
    ],

    'credentials' => [
        'identifier_field' => 'email',
        'identifier_key' => 'email',
        'password_field' => 'password',
    ],

    'response' => [
        'access_token' => 'access_token',
        'token_type' => 'token_type',
        'expires_in' => 'expires_in',
        'refresh_token' => 'refresh_token',
        'refresh_expires_in' => 'refresh_expires_in',
    ],

    'refresh' => [
        'enabled' => false,
        'transport' => RefreshTransport::Json->value,
        'request_field' => 'refresh_token',
        'ttl' => 14 * 24 * 60 * 60, // seconds
        'sliding' => false,
        'max_ttl' => 30 * 24 * 60 * 60, // seconds, used when sliding is enabled
        'cookie' => [
            'name' => 'jwt_refresh',
            'ttl' => null, // seconds, null follows the refresh session
            'path' => '/',
            'domain' => null,
            'secure' => true,
            'same_site' => CookieSameSite::Lax->value,
            'allowed_origins' => null, // null uses the origin of app.url
        ],
    ],

    'routes' => [
        'login' => [
            'enabled' => false,
            'path' => '/api/auth/login',
            'name' => 'jwt-auth.login',
            'middleware' => null, // null uses the api group and a login limit of 10 requests per minute
        ],
        'refresh' => [
            'enabled' => false,
            'path' => '/api/auth/refresh',
            'name' => 'jwt-auth.refresh',
            'middleware' => null, // null uses the api group and a refresh limit of 60 requests per minute
        ],
        'logout' => [
            'enabled' => false,
            'path' => '/api/auth/logout',
            'name' => 'jwt-auth.logout',
            'middleware' => null, // null uses the api group and a logout limit of 60 requests per minute
        ],
    ],
];
