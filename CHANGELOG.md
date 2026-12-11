# Changelog

## 0.1.0 (2026-12-12)

First release.

- Radiance ID: sign-in (authorization code + S256 PKCE, state, nonce), RS256 ID token verification against the key set,
  userinfo, sign-out address. Rust crate `radiance-id`; PHP `Radiance\Sdk\Id\Client` and a Laravel Socialite provider.
- Radiance Flow: Connect JSON client (dispatch, batches, events, late results, any unary call) and the signed HTTPS run
  (signature and time check, lease book, NDJSON lines). Rust crate `radiance-flow`; PHP `Radiance\Sdk\Flow`.
- Radiance Hub: tickets and signed pushes. Rust crate `radiance-hub`; PHP `Radiance\Sdk\Hub`.
- Radiance Board: REST client (cards, comments, checklists, attachments, reviews, search). Rust crate
  `radiance-board`; PHP `Radiance\Sdk\Board\Client`.
