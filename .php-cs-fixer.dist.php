<?php

declare(strict_types=1);

use PhpCsFixer\Config;
use PhpCsFixer\Finder;

$finder = (new Finder())->in([
    __DIR__.'/config',
    __DIR__.'/database',
    __DIR__.'/routes',
    __DIR__.'/src',
    __DIR__.'/tests',
]);

return (new Config())
    ->setFinder($finder)
    ->setUsingCache(false)
    ->setRules(['@Symfony' => true]);
