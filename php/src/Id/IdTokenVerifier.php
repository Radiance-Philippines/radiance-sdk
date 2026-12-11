<?php

declare(strict_types=1);

namespace Radiance\Sdk\Id;

/**
 * Verifies a Radiance ID token with no network: RS256 signature against a key set, then iss, aud, azp, exp, nbf, iat,
 * nonce and sub. Only RS256 is accepted: never "none", never a shared-secret algorithm.
 */
final class IdTokenVerifier
{
    public const LEEWAY = 60;

    /**
     * @param list<array<string, mixed>> $keys the issuer's JWKS "keys"
     * @param string|null $nonce the nonce sent with this sign-in (null only for tokens that carry none on purpose)
     * @return array<string, mixed> the verified claims
     */
    public static function verify(string $jwt, array $keys, string $issuer, string $clientId, ?string $nonce, ?float $now = null): array
    {
        $now ??= microtime(true);
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new OidcException('The ID token is malformed.');
        }
        [$h, $p, $s] = $parts;
        $header = self::decodeJson($h);
        if (($header['alg'] ?? null) !== 'RS256') {
            throw new OidcException('The ID token must be signed with RS256.');
        }
        $kid = $header['kid'] ?? null;
        $candidates = array_values(array_filter($keys, static fn (mixed $k): bool => is_array($k)
            && ($k['kty'] ?? null) === 'RSA'
            && in_array($k['use'] ?? 'sig', ['sig'], true)
            && in_array($k['alg'] ?? 'RS256', ['RS256'], true)
            && is_string($k['n'] ?? null) && is_string($k['e'] ?? null)
            && (!is_string($kid) || ($k['kid'] ?? null) === $kid)));
        if ($candidates === []) {
            throw new OidcException('No signing key matches the ID token.');
        }
        $signature = self::base64UrlDecode($s);
        $ok = false;
        foreach ($candidates as $key) {
            $public = openssl_pkey_get_public(self::pemFromJwk($key));
            if ($public !== false && openssl_verify("{$h}.{$p}", $signature, $public, OPENSSL_ALGO_SHA256) === 1) {
                $ok = true;
                break;
            }
        }
        if (!$ok) {
            throw new OidcException('The ID token signature is not valid.');
        }
        $claims = self::decodeJson($p);
        self::checkClaims($claims, $issuer, $clientId, $nonce, $now);

        return $claims;
    }

    /** @param array<string, mixed> $c */
    private static function checkClaims(array $c, string $issuer, string $clientId, ?string $nonce, float $now): void
    {
        if (!is_string($c['iss'] ?? null) || rtrim($c['iss'], '/') !== rtrim($issuer, '/')) {
            throw new OidcException('The ID token was issued by someone else.');
        }
        $aud = $c['aud'] ?? null;
        $audiences = is_array($aud) ? $aud : [$aud];
        if (!in_array($clientId, $audiences, true)) {
            throw new OidcException('The ID token was not issued for this app.');
        }
        if ((count($audiences) > 1 && ($c['azp'] ?? null) !== $clientId) || (isset($c['azp']) && $c['azp'] !== $clientId)) {
            throw new OidcException('The ID token has an unexpected authorized party.');
        }
        // NumericDate (RFC 7519): Radiance ID sends exp/iat with a fraction of a second, so an int or a float is read
        if (!self::isNumericDate($c['exp'] ?? null) || $now > $c['exp'] + self::LEEWAY) {
            throw new OidcException('The ID token has expired.');
        }
        foreach (['iat', 'nbf'] as $k) {
            if (isset($c[$k]) && (!self::isNumericDate($c[$k]) || $now < $c[$k] - self::LEEWAY)) {
                throw new OidcException('The ID token is not valid yet.');
            }
        }
        if ($nonce !== null && ($nonce === '' || !is_string($c['nonce'] ?? null) || !hash_equals($nonce, $c['nonce']))) {
            throw new OidcException('The ID token nonce does not match this sign-in.');
        }
        if (!is_string($c['sub'] ?? null) || $c['sub'] === '') {
            throw new OidcException('The ID token has no subject.');
        }
    }

    /** @return array<string, mixed> */
    private static function decodeJson(string $segment): array
    {
        $data = json_decode(self::base64UrlDecode($segment), true);
        if (!is_array($data)) {
            throw new OidcException('The ID token is malformed.');
        }

        return $data;
    }

    public static function base64UrlDecode(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        if ($decoded === false) {
            throw new OidcException('The ID token is malformed.');
        }

        return $decoded;
    }

    public static function base64UrlEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * A PEM public key from the RSA modulus and exponent of a JWK.
     *
     * @param array<string, mixed> $jwk
     */
    public static function pemFromJwk(array $jwk): string
    {
        $modulus = self::derInteger(self::base64UrlDecode((string) $jwk['n']));
        $exponent = self::derInteger(self::base64UrlDecode((string) $jwk['e']));
        $rsaPublicKey = self::derTlv(0x30, $modulus . $exponent);
        $algorithm = self::derTlv(0x30, "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01\x05\x00");
        $spki = self::derTlv(0x30, $algorithm . self::derTlv(0x03, "\x00" . $rsaPublicKey));

        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '' || ord($bytes[0]) > 0x7F) {
            $bytes = "\x00" . $bytes;
        }

        return self::derTlv(0x02, $bytes);
    }

    private static function derTlv(int $tag, string $value): string
    {
        $length = strlen($value);
        if ($length < 0x80) {
            $encoded = chr($length);
        } else {
            $bytes = ltrim(pack('N', $length), "\x00");
            $encoded = chr(0x80 | strlen($bytes)) . $bytes;
        }

        return chr($tag) . $encoded . $value;
    }

    private static function isNumericDate(mixed $value): bool
    {
        return (is_int($value) || (is_float($value) && is_finite($value))) && $value > 0;
    }
}
