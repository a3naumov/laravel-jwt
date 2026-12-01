<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Routing;

use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Config\RoutesConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Http\Controller\LoginController;
use A3Naumov\JwtAuth\Laravel\Http\Controller\LogoutController;
use A3Naumov\JwtAuth\Laravel\Http\Controller\RefreshController;
use A3Naumov\JwtAuth\Laravel\Http\Middleware\RequireTrustedOrigin;
use Illuminate\Routing\Router;

final readonly class JwtRouteRegistrar
{
    public function __construct(
        private Router $router,
        private RoutesConfig $routesConfig,
        private RefreshConfig $refreshConfig,
    ) {
    }

    /**
     * @throws InvalidConfiguration
     */
    public function register(): void
    {
        $this->registerPost('login', LoginController::class);

        if ($this->refreshConfig->enabled()) {
            $this->registerPost('refresh', RefreshController::class);
            $this->registerPost('logout', LogoutController::class);
        }
    }

    /**
     * @param class-string $controller
     *
     * @throws InvalidConfiguration
     */
    private function registerPost(string $name, string $controller): void
    {
        if (!$this->routesConfig->enabled($name)) {
            return;
        }

        try {
            $this->router->post($this->routesConfig->path($name), $controller)
                ->name($this->routesConfig->name($name))
                ->middleware(RequireTrustedOrigin::class)
                ->middleware($this->routesConfig->middleware($name));
        }
        catch (\InvalidArgumentException $exception) {
            throw new InvalidConfiguration('Could not register the JWT routes.', previous: $exception);
        }
    }
}
