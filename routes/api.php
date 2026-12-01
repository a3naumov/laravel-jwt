<?php

declare(strict_types=1);

use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Config\RoutesConfig;
use A3Naumov\JwtAuth\Laravel\Http\Controller\LoginController;
use A3Naumov\JwtAuth\Laravel\Http\Controller\LogoutController;
use A3Naumov\JwtAuth\Laravel\Http\Controller\RefreshController;
use A3Naumov\JwtAuth\Laravel\Http\Middleware\RequireTrustedOrigin;
use Illuminate\Support\Facades\Route;

$routes = [
    'login' => LoginController::class,
];

if (app(RefreshConfig::class)->enabled()) {
    $routes['refresh'] = RefreshController::class;
    $routes['logout'] = LogoutController::class;
}

$routesConfig = app(RoutesConfig::class);

foreach ($routes as $name => $controller) {
    if (!$routesConfig->enabled($name)) {
        continue;
    }

    Route::post($routesConfig->path($name), $controller)
        ->name($routesConfig->name($name))
        ->middleware(RequireTrustedOrigin::class)
        ->middleware($routesConfig->middleware($name));
}
