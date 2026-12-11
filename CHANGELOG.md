# Changelog

## 0.2.0 (2026-12-12)

Security fix: please upgrade from 0.1.0.

- Flow `LeaseBook` (Rust and PHP) keeps each used lease for a time window (the skew each way and a minute,
  `LEASE_KEEP_S` / `LeaseBook::KEEP`), never by count. In 0.1.0 a flood of new leases could push an old one out while
  its signed request was still good, so it could be replayed (the same weakness Aikido found in POS v3, fixed there
  before). Rust: `LeaseBook::new()` and `take(lease, now_s)`; it serializes as `{lease: time}`, the file POS v3 and
  the PHP book write. PHP: `new LeaseBook($file, $keepSeconds)`, `take($lease, $now)`. The PHP book tells the
  file's old list from its object by the values, so a numeric lease (an int key in PHP) is still remembered.
- PHP: hosts without the cURL extension work: `StreamTransport` (PHP streams, TLS checked, no redirects) is used when
  cURL is missing; `ext-curl` moved to "suggest". Both transports refuse header names and values that could inject
  headers.
- PHP: `Flow\FlowException::$fromFlow` says whether the code came from Flow's own error body.
- PHP: JSON bodies replace invalid UTF-8 instead of throwing, so a bad byte in a name never stops a call.

## 0.1.0 (2026-12-12)

First release.

- Radiance ID: sign-in (authorization code + S256 PKCE, state, nonce), RS256 ID token verification against the key set,
  userinfo, sign-out address. Rust crate `radiance-id`; PHP `Radiance\Sdk\Id\Client` and a Laravel Socialite provider.
- Radiance Flow: Connect JSON client (dispatch, batches, events, late results, any unary call) and the signed HTTPS run
  (signature and time check, lease book, NDJSON lines). Rust crate `radiance-flow`; PHP `Radiance\Sdk\Flow`.
- Radiance Hub: tickets and signed pushes. Rust crate `radiance-hub`; PHP `Radiance\Sdk\Hub`.
- Radiance Board: REST client (cards, comments, checklists, attachments, reviews, search). Rust crate
  `radiance-board`; PHP `Radiance\Sdk\Board\Client`.
