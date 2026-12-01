<?php

declare(strict_types=1);

return [
    'guard' => 'jwt',

    'access' => [
        'algorithm' => env('JWT_AUTH_ALGORITHM', 'HS256'),
        'secret' => env('JWT_AUTH_SECRET'),
        'private_key' => env('JWT_AUTH_PRIVATE_KEY'),
        'public_key' => env('JWT_AUTH_PUBLIC_KEY'),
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
    ],

    'routes' => [
        'login' => [
            'enabled' => false,
            'path' => '/api/auth/login',
            'name' => 'jwt-auth.login',
            'middleware' => null, // null uses ['api', 'throttle:10,1']
        ],
    ],
];
