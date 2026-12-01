<?php

declare(strict_types=1);

use A3Naumov\JwtAuth\Laravel\Http\LoginController;
use Illuminate\Support\Facades\Route;

$login = config('jwt-auth.routes.login');
if ($login['enabled']) {
    Route::post($login['path'], LoginController::class)
        ->name($login['name'])
        ->middleware($login['middleware'] ?? ['api', 'throttle:10,1']);
}
