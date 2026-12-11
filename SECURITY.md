# Security

Please report a vulnerability privately through GitHub's "Report a vulnerability" (Security tab) on this repository,
not in a public issue. We answer within three working days.

The SDK never logs secrets or tokens, verifies TLS, follows no redirects with credentials, and accepts only RS256 ID
tokens checked against the issuer's key set.
