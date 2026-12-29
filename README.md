# OpenID Connect for Laravel (minvws/openid-connect-php-laravel)

This package is an OpenID Connect implementation for Laravel, based on the
[jumbojett/OpenID-Connect-PHP](https://github.com/jumbojett/OpenID-Connect-PHP) package. It provides a convenient way to
integrate OpenID Connect into your Laravel application.

## Installation

### Requirements

Before using the OpenID Connect package for Laravel, ensure that your development environment meets the following
requirements:

- PHP 8.2 or higher.
- Laravel 10, 11, 12 or 13 (`illuminate/contracts` ^10.0 | ^11.0 | ^12.0 | ^13.0): the package is designed to work
  with Laravel, so you should have a Laravel application set up and running.
- Composer: you will need Composer installed to install and manage the package and its dependencies.
- **Recommended:** for optimal cryptographic performance (especially for RSA operations), it is highly recommended to
  enable the [GMP](https://www.php.net/manual/en/book.gmp.php) or [BCMath](https://www.php.net/manual/en/book.bc.php)
  PHP extensions. These extensions significantly improve the speed of cryptographic operations used by the underlying
  JWT library.

### Install

You can install the package via Composer package manager:

```bash
composer require minvws/openid-connect-php-laravel
```

The `MinVWS\OpenIDConnectLaravel\OpenIDConnectServiceProvider` service provider is registered automatically through
Laravel package discovery.

### Setup

Publish the configuration file:

```bash
php artisan vendor:publish --provider="MinVWS\OpenIDConnectLaravel\OpenIDConnectServiceProvider"
```

This command will publish the configuration file to your Laravel application's config directory. The configuration file
is named `oidc.php`.

## Configuration

To use this package, you need to configure the following variables in your Laravel application's `.env` file or
through environment variables:

- `OIDC_ISSUER`: The issuer URL of the OpenID Connect provider.
- `OIDC_CLIENT_ID`: The client ID of the OpenID Connect provider.
- `OIDC_CLIENT_SECRET`: If needed, the client secret of the OpenID Connect provider.
- `OIDC_DECRYPTION_KEY_PATH`: Only needed when the response of the user info endpoint is encrypted. This is the path
  to the JWE decryption key. Multiple decryption key paths can be specified, separated by commas.
- `OIDC_ADDITIONAL_SCOPES`: By default, the openid scope is requested. If you need additional scopes, you can specify
  them here as a comma-separated list.
- `OIDC_CODE_CHALLENGE_METHOD`: Code Challenge Method used for Proof Key for Code Exchange (PKCE). The default value
  is `S256`.

### Client Authentication

By default, the client authentication method used is either `client_secret_basic`, `client_secret_post`,
`client_secret_jwt`, or no authentication, depending on provider support. To use `private_key_jwt` client
authentication, configure the following options:

- `OIDC_SIGNING_PRIVATE_KEY_PATH`: The file path to the private key used for signing the JWT.
- `OIDC_SIGNING_ALGORITHM`: The signing algorithm used for `private_key_jwt` client authentication. The default
  value is `RS256`.

The `client_authentication.signature_algorithms` (default: `RS256`) and
`client_authentication.token_lifetime_in_seconds` (default: `60`) options can be changed in the published `oidc.php`
configuration file.

### Cache Configuration

The package provides a configurable cache for caching the OpenID Connect configuration. You can customize the behavior
of the cache using the following configuration options:

- `OIDC_CONFIGURATION_CACHE_DRIVER`: The cache store to use for caching OpenID Connect configuration. The default
  value is `file`.
- `OIDC_CONFIGURATION_CACHE_TTL`: The cache TTL (time-to-live) in seconds for the OpenID Connect configuration. The
  default value is `86400` (24 hours).

### Route Configuration

The package provides a configurable login route for OpenID Connect authentication. You can customize the behavior of
the login route using the following configuration options:

- `OIDC_LOGIN_ROUTE_ENABLED`: Enable or disable the login route. Set this value to true or false.
- `OIDC_LOGIN_ROUTE`: The URL of the login route. The default value is `/oidc/login`.

The middleware (default: `web`) and the prefix (default: empty) of the login route can be changed with the
`route_configuration.middleware` and `route_configuration.prefix` options in the published `oidc.php` configuration
file.

### TLS Certificate Verification

By default, the package verifies the TLS certificate when making requests to the issuer. If you want to disable TLS
certificate verification, you can set the `OIDC_TLS_VERIFY` variable to false in your environment configuration
(this is insecure). The value is used as the Guzzle `verify` option, so it can also be set to the path of a custom CA
bundle.

## Usage

Once you have configured the necessary variables, you can go to the `/oidc/login` route that is available by default.

### Login Route

The package provides a pre-configured login route (named `oidc.login`) for OpenID Connect authentication. The login
route is available out of the box and can be accessed at `/oidc/login`. A `login_hint` query parameter is passed on
to the OpenID Connect provider.

To enable or disable the login route, you can update the `OIDC_LOGIN_ROUTE_ENABLED` variable in your environment
configuration. Set it to true to enable the login route or false to disable it. To change the URL of the login route,
you can update the `OIDC_LOGIN_ROUTE` variable in your environment configuration.

### Customizing Login Response Handler

The package includes a default `LoginResponseHandler` class that returns a JSON response containing user information.
However, you have the flexibility to customize the login response according to your project's needs.

To bind your own implementation of the `LoginResponseHandlerInterface`, you can use the following code in your
Laravel application:

```php
use MinVWS\OpenIDConnectLaravel\Http\Responses\LoginResponseHandlerInterface;

$this->app->bind(LoginResponseHandlerInterface::class, YourCustomLoginResponse::class);
```

Replace `YourCustomLoginResponse` with the class name of your custom implementation. By binding your own response
class, you can define the desired behavior and format of the login response.

Make sure to implement the `LoginResponseHandlerInterface` in your custom response handler class to ensure
compatibility.

### Customizing Exception Handler

Exceptions during authentication and while requesting the user info are handled by the
`MinVWS\OpenIDConnectLaravel\Services\ExceptionHandler` class. You can bind your own implementation of
`MinVWS\OpenIDConnectLaravel\Services\ExceptionHandlerInterface` in the same way as the login response handler.

### Having Issues?

If you are experiencing timeout issues, please check that the [GMP](https://www.php.net/manual/en/book.gmp.php) or
[BCMath](https://www.php.net/manual/en/book.bc.php) PHP extension is installed and enabled. These extensions are
recommended for optimal performance, especially for RSA operations, and can significantly speed up cryptographic
operations used by the underlying JWT library.

## Development

Run the tests, static analysis and code style checks (PHPUnit, PHPStan, Psalm and PHP_CodeSniffer):

```bash
composer test
```

The individual tools can be run with `composer phpcs`, `composer phpcbf`, `composer phpstan` and `composer psalm`.

## Contributing

If you encounter any issues or have suggestions for improvements, please open an issue or submit a pull request on the
[GitHub repository](https://github.com/minvws/nl-rdo-openid-connect-php-laravel). For non-trivial changes, we recommend opening an issue first so
we can discuss your planned changes. This increases the chance that your pull request will be accepted.

## License

This repository is released under the EUPL-1.2 license. See [LICENSE](./LICENSE) for details.

This repository follows the [REUSE Specification](https://reuse.software/spec-3.3/).
See [REUSE.toml](./REUSE.toml) for details.

## Part of iCore

This package is part of the iCore project.
