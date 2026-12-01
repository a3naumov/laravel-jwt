<?php

declare(strict_types=1);

use A3Naumov\JwtAuth\Laravel\Http\LoginController;
use A3Naumov\JwtAuth\Laravel\Http\LogoutController;
use A3Naumov\JwtAuth\Laravel\Http\RefreshController;
use A3Naumov\JwtAuth\Laravel\Http\RequireTrustedOrigin;
use Illuminate\Support\Facades\Route;

$routes = [
    'login' => [LoginController::class, 'throttle:10,1'],
];
if (config('jwt-auth.refresh.enabled')) {
    $routes['refresh'] = [RefreshController::class, 'throttle:60,1'];
    $routes['logout'] = [LogoutController::class, 'throttle:60,1'];
}

foreach ($routes as $name => [$controller, $limit]) {
    $route = config('jwt-auth.routes.'.$name);
    if ($route['enabled']) {
        Route::post($route['path'], $controller)
            ->name($route['name'])
            ->middleware(RequireTrustedOrigin::class)
            ->middleware($route['middleware'] ?? ['api', $limit]);
    }
}
