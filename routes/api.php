<?php

declare(strict_types=1);

use A3Naumov\JwtAuth\Laravel\Http\LoginController;
use A3Naumov\JwtAuth\Laravel\Http\LogoutController;
use A3Naumov\JwtAuth\Laravel\Http\RefreshController;
use A3Naumov\JwtAuth\Laravel\Http\RequireTrustedOrigin;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Route;

$routes = [
    'login' => [LoginController::class, 10],
];
if (config('jwt-auth.refresh.enabled')) {
    $routes['refresh'] = [RefreshController::class, 60];
    $routes['logout'] = [LogoutController::class, 60];
}

foreach ($routes as $name => [$controller, $limit]) {
    $key = 'jwt-auth.routes.'.$name;
    if (!Config::get($key.'.enabled')) {
        continue;
    }

    $middleware = Config::get($key.'.middleware') ?? ['api', "throttle:$limit,1,jwt-auth.$name:"];
    if (!is_string($middleware) && !is_array($middleware)) {
        throw new InvalidArgumentException('JWT route middleware must be an array or string.');
    }

    Route::post(Config::string($key.'.path'), $controller)
        ->name(Config::string($key.'.name'))
        ->middleware(RequireTrustedOrigin::class)
        ->middleware($middleware);
}
