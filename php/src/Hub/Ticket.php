<?php

declare(strict_types=1);

namespace Radiance\Sdk\Hub;

/**
 * A ticket for one person's live line on one key (shop or channel), signed with the app's hub secret:
 * <b64url JSON {"s": key, "p": person, "e": expiry, "pl"?: platform}>.<b64url HMAC-SHA256 of the first part>.
 * The screen opens GET <hub>/<app>/stream?t=<ticket>&after=<last id>.
 */
final class Ticket
{
    public const PLATFORMS = ['web', 'android', 'windows', 'ios', 'linux'];
    public const MIN_SECRET = 32;

    public static function sign(string $secret, string $key, int $person, int $ttl = 600, ?string $platform = null, ?int $now = null): string
    {
        if (strlen($secret) < self::MIN_SECRET) {
            throw new \InvalidArgumentException('The app secret must be at least 32 characters.');
        }
        if (!self::validKey($key) || $person <= 0) {
            throw new \InvalidArgumentException('A ticket needs a key ([a-z0-9_-]{1,64}) and a person > 0.');
        }
        if ($platform !== null && !in_array($platform, self::PLATFORMS, true)) {
            throw new \InvalidArgumentException("Unknown platform {$platform}.");
        }
        $data = ['s' => $key, 'p' => $person, 'e' => ($now ?? time()) + $ttl];
        if ($platform !== null) {
            $data['pl'] = $platform;
        }
        $body = self::b64url((string) json_encode($data, JSON_UNESCAPED_SLASHES));

        return $body . '.' . self::b64url(hash_hmac('sha256', $body, $secret, true));
    }

    /**
     * Reads a ticket the way the hub does.
     *
     * @return array{key: string, person: int, expires: int, platform: string}|null
     */
    public static function verify(string $ticket, string $secret, ?int $now = null): ?array
    {
        if (strlen($ticket) > 512 || !str_contains($ticket, '.')) {
            return null;
        }
        [$body, $sig] = explode('.', $ticket, 2);
        if (!hash_equals(self::b64url(hash_hmac('sha256', $body, $secret, true)), $sig)) {
            return null;
        }
        $d = json_decode((string) base64_decode(strtr($body, '-_', '+/'), true), true);
        if (!is_array($d) || !is_string($d['s'] ?? null) || !self::validKey($d['s']) || !is_int($d['p'] ?? null) || $d['p'] <= 0
            || !is_numeric($d['e'] ?? null) || $d['e'] < ($now ?? time())) {
            return null;
        }
        $platform = $d['pl'] ?? 'web';
        if (!is_string($platform) || !in_array($platform, self::PLATFORMS, true)) {
            return null;
        }

        return ['key' => $d['s'], 'person' => $d['p'], 'expires' => (int) $d['e'], 'platform' => $platform];
    }

    public static function validKey(string $key): bool
    {
        return preg_match('/^[a-z0-9_-]{1,64}$/', $key) === 1;
    }

    private static function b64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
