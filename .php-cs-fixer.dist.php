<?php

declare(strict_types=1);

use PhpCsFixer\Config;
use PhpCsFixer\Finder;

$finder = new Finder()->in([
    __DIR__.'/config',
    __DIR__.'/routes',
    __DIR__.'/src',
    __DIR__.'/tests',
]);

return new Config()
    ->setFinder($finder)
    ->setUsingCache(false)
    ->setRules([
        '@Symfony' => true,
        'blank_line_before_statement' => [
            'statements' => [
                'break', 'case', 'continue', 'declare', 'default', 'do', 'exit',
                'for', 'foreach', 'goto', 'if', 'return', 'switch', 'throw',
                'try', 'while', 'yield', 'yield_from',
            ],
        ],
        'control_structure_continuation_position' => ['position' => 'next_line'],
    ]);
