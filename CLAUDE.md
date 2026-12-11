# radiance-sdk

Rust crates (`crates/radiance-{id,flow,hub,board}`) and one PHP package (`radiance/sdk`, `php/src`) for Radiance ID,
Flow, Hub and Board. Public repository: crates.io and Packagist.

- Builds and tests run on ribs02 (`ribs` skill), never on the laptop:
  `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `composer install && vendor/bin/phpunit`.
- Every protocol detail follows its server's own document: Flow `docs/PROTOCOL.md`, the hub's `lib/ticket.mjs` and
  README, the Board's `/api/v1/openapi.json`, Radiance ID's discovery document. A change on the server side is mirrored
  in both languages in the same PR, with a test on each side.
- No private key in the repo: tests generate their own.
- Security scanning: SECURITY_SCANNING_BLUEPRINT.md in Radiance-Philippines/blueprints (Aikido, SonarQube Cloud,
  badges in the README).
- Version bumps: the workspace version and the git tag `vX.Y.Z` move together; CHANGELOG.md first.
