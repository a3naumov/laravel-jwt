# Running tests

Enable PHP's `pdo_sqlite` extension and run PHPUnit from the package root.

```bash
composer install
composer test
```

The functional suite boots Laravel through Testbench and uses SQLite in memory. The concurrent rotation test runs two PHP processes against a shared temporary SQLite file, then removes the file. The suite uses its own database settings.

## Code checks

Run PHPStan at its maximum level and check the Symfony coding standard.

```bash
composer analyse
composer cs:check
```

Run `composer cs:fix` to apply the coding standard.
