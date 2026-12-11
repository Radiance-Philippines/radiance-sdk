# Radiance SDK

[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=Radiance-Philippines_radiance-sdk&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=Radiance-Philippines_radiance-sdk)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=Radiance-Philippines_radiance-sdk&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=Radiance-Philippines_radiance-sdk)
[![Scanned by Aikido](https://img.shields.io/badge/security-scanned%20by%20Aikido-6551F5)](https://www.aikido.dev)

Rust crates and a PHP package for the services of Radiance Innovation Centers in the Philippines, so any Rust or PHP
project can use them with one dependency:

| Service | What it is | Rust crate | PHP (`radiance/sdk`) |
|---|---|---|---|
| **Radiance ID** | Sign-in for every Radiance app (`https://id.radianceph.com`, OpenID Connect) | [`radiance-id`](crates/radiance-id) | `Radiance\Sdk\Id\Client`, Laravel Socialite: `Radiance\Sdk\Id\Laravel\RadianceIdProvider` |
| **Radiance Flow** | Jobs, batches, pipelines, schedules and events | [`radiance-flow`](crates/radiance-flow) | `Radiance\Sdk\Flow\Client`, `Radiance\Sdk\Flow\Run` |
| **Radiance Hub** | Live lines (Server-Sent Events) for screens and apps (`https://hub.radianceph.com`) | [`radiance-hub`](crates/radiance-hub) | `Radiance\Sdk\Hub\Ticket`, `Radiance\Sdk\Hub\Pusher` |
| **Radiance Board** | Projects, boards and cards (`https://board.radianceph.com/api/v1`) | [`radiance-board`](crates/radiance-board) | `Radiance\Sdk\Board\Client` |

## Install

Not on crates.io or Packagist yet: take it from GitHub, pinned to a tag.

Rust (`Cargo.toml`, only the crates you use):

```toml
radiance-id = { git = "https://github.com/Radiance-Philippines/radiance-sdk", tag = "v0.1.0" }
radiance-flow = { git = "https://github.com/Radiance-Philippines/radiance-sdk", tag = "v0.1.0" }
```

PHP 8.2+ (`ext-curl`, `ext-json`, `ext-openssl`; no other dependency, so it runs on shared hosting), in `composer.json`:

```json
"repositories": [{ "type": "vcs", "url": "https://github.com/Radiance-Philippines/radiance-sdk" }],
"require": { "radiance/sdk": "^0.1" }
```

## Radiance ID: sign in

Register the app in Radiance ID's admin (IAM → OIDC clients) for a client id and secret, with your callback address.
Key your users on `sub`, never on the email.

```rust
let id = radiance_id::Client::new(radiance_id::Config::new("my-app", secret, "https://my.app/auth/callback"))?;
let start = id.start().await?;                 // keep start.pending in the session, redirect to start.url
let user = id.finish(&pending, &state, &code).await?;   // the callback
```

```php
$id = new Radiance\Sdk\Id\Client('my-app', $secret, 'https://my.app/auth/callback');
[$url, $pending] = $id->start();               // keep $pending in the session, redirect to $url
$user = $id->finish($pending, $_GET['state'], $_GET['code']);   // the callback
```

Laravel: `Socialite::extend('radiance-id', fn ($app) => Socialite::buildProvider(RadianceIdProvider::class, config('services.radiance_id')))`
(the class comment has the config).

What is checked: authorization code with S256 PKCE, state, nonce; the ID token's RS256 signature against the issuer's
key set (fetched again for an unknown key id), `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, `nonce` and `sub`. `none` and
shared-secret algorithms are refused.

## Radiance Flow: jobs and signed runs

```rust
let flow = radiance_flow::Client::new("https://live.radianceph.com:8443", token)?;
flow.dispatch(&JobSpec::new("shop.snapshot").queue("posv3").param("shop", "demo"), Some("snap-demo-2026-12-12")).await?;
```

```php
$flow = new Radiance\Sdk\Flow\Client('https://live.radianceph.com:8443', $token);
$flow->dispatch(['name' => 'shop.snapshot', 'queue' => 'posv3', 'params' => ['shop' => 'demo']], requestId: 'snap-demo-2026-12-12');
```

When Flow calls your site to run a job (an HTTPS runner), `Run` (PHP) and `radiance_flow::run` (Rust) check the
signature and the time, refuse a used lease, read the job and write the NDJSON answer. See the class comments for the
seven checks a runner must make. Rust apps that hold Flow's two-way work stream on the tailnet use the gRPC client in
the radiance-flow repository instead. Laravel apps can also use `radiance/flow-laravel` as a queue driver.

## Radiance Hub: live lines

```php
$ticket = Radiance\Sdk\Hub\Ticket::sign($secret, 'demo', $personId);      // the screen opens <hub>/<app>/stream?t=…
(new Radiance\Sdk\Hub\Pusher('https://hub.radianceph.com', 'pos', $secret))
    ->push(['demo' => [Radiance\Sdk\Hub\Pusher::event(1234, $personId, 'notice', ['text' => 'Hello'])]]);
```

## Radiance Board: report work

A personal access token from Board → Settings → API tokens.

```php
$board = new Radiance\Sdk\Board\Client($token);
$card = $board->createCard($listId, 'Nightly backup failed', 'The 03:00 run exited 1. Done when it runs.');
$board->comment($card['id'], 'Log attached');
```

## Secrets

Client secrets, Flow tokens, hub secrets and Board tokens come from Flow's Secrets & Variables (or your platform's
secret store), never from the repo or a committed `.env`.

## Development

Builds and tests run on the ribs02 build server, never on a laptop:

```sh
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings
composer install && vendor/bin/phpunit
```

The tests make their own throwaway RSA keys; no private key is committed. Security scanning follows the Radiance
security scanning blueprint (Aikido and SonarQube Cloud).

## License

Rust crates: MIT or Apache-2.0, at your option. PHP package: MIT.
