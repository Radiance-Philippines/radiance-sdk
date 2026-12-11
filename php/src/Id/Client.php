<?php

declare(strict_types=1);

namespace Radiance\Sdk\Id;

use Radiance\Sdk\Http\CurlTransport;
use Radiance\Sdk\Http\Transport;
use Radiance\Sdk\Http\TransportException;

/**
 * Sign in with Radiance ID from any PHP app (no framework): authorization code + S256 PKCE, state and nonce, and the
 * ID token checked against the issuer's key set.
 *
 *     $id = new Client(clientId: 'my-app', clientSecret: $secret, redirectUri: 'https://my.app/auth/callback');
 *     // sign-in button
 *     [$url, $pending] = $id->start();
 *     $_SESSION['radiance_id'] = $pending;            // an array: state, nonce, verifier
 *     header('Location: ' . $url);
 *     // callback
 *     $user = $id->finish($_SESSION['radiance_id'] ?? [], $_GET['state'] ?? '', $_GET['code'] ?? '');
 *     unset($_SESSION['radiance_id']);                // single use
 *     $user['claims']['sub'];                         // key your users on sub, never on the email
 *
 * Discovery and the key set are kept for an hour in memory; give a `$cache` (get/set callables, e.g. APCu or your
 * framework's cache) to keep them across requests.
 */
final class Client
{
    public const ISSUER = 'https://id.radianceph.com';

    private readonly string $issuer;

    private Transport $http;

    /** @var array<string, array{at: int, value: mixed}> */
    private array $memory = [];

    /**
     * @param list<string> $scopes
     * @param array{get: callable(string): mixed, set: callable(string, mixed, int): void}|null $cache
     */
    public function __construct(
        public readonly string $clientId,
        private readonly string $clientSecret,
        public readonly string $redirectUri,
        string $issuer = self::ISSUER,
        private readonly array $scopes = ['openid', 'email', 'profile'],
        ?Transport $transport = null,
        private readonly ?array $cache = null,
        private readonly float $timeout = 10.0,
    ) {
        $this->issuer = rtrim(trim($issuer), '/');
        if ($clientId === '' || $clientSecret === '') {
            throw new \InvalidArgumentException('clientId and clientSecret are required');
        }
        if (filter_var($this->issuer, FILTER_VALIDATE_URL) === false || filter_var($redirectUri, FILTER_VALIDATE_URL) === false) {
            throw new \InvalidArgumentException('issuer and redirectUri must be URLs');
        }
        $this->http = $transport ?? CurlTransport::orStreams();
    }

    public function issuer(): string
    {
        return $this->issuer;
    }

    /** @return array<string, mixed> the discovery document */
    public function discovery(): array
    {
        return $this->remember('discovery', function (): array {
            $d = $this->getJson($this->issuer . '/.well-known/openid-configuration');
            if (!is_string($d['issuer'] ?? null) || rtrim($d['issuer'], '/') !== $this->issuer) {
                throw new OidcException('Discovery issuer does not match the configured issuer.', true);
            }
            foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $key) {
                if (!is_string($d[$key] ?? null)) {
                    throw new OidcException("Discovery document has no {$key}.", true);
                }
            }

            return $d;
        });
    }

    /** @return list<array<string, mixed>> the signing keys */
    public function keys(bool $fresh = false): array
    {
        if ($fresh) {
            unset($this->memory['jwks']);
            if ($this->cache !== null) {
                ($this->cache['set'])($this->cacheKey('jwks'), null, 1);
            }
        }

        return $this->remember('jwks', function (): array {
            $set = $this->getJson((string) $this->discovery()['jwks_uri']);

            return array_values(array_filter($set['keys'] ?? [], 'is_array'));
        });
    }

    /**
     * A new sign-in.
     *
     * @return array{0: string, 1: array{state: string, nonce: string, verifier: string}} the address, and what to keep
     */
    public function start(): array
    {
        $pending = [
            'state' => IdTokenVerifier::base64UrlEncode(random_bytes(32)),
            'nonce' => IdTokenVerifier::base64UrlEncode(random_bytes(32)),
            'verifier' => IdTokenVerifier::base64UrlEncode(random_bytes(48)),
        ];
        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri,
            'scope' => implode(' ', $this->scopes),
            'state' => $pending['state'],
            'nonce' => $pending['nonce'],
            'code_challenge' => self::pkceChallenge($pending['verifier']),
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);
        $endpoint = (string) $this->discovery()['authorization_endpoint'];

        return [$endpoint . (str_contains($endpoint, '?') ? '&' : '?') . $query, $pending];
    }

    /**
     * The callback: checks the state against what was kept, exchanges the code, verifies the ID token.
     *
     * @param array<string, mixed> $pending what start() gave
     * @return array{claims: array<string, mixed>, access_token: ?string, id_token: string}
     */
    public function finish(array $pending, string $state, string $code): array
    {
        if ($state === '' || !is_string($pending['state'] ?? null) || !hash_equals($pending['state'], $state)) {
            throw new OidcException('The sign-in state does not match. Start again.');
        }
        if ($code === '') {
            throw new OidcException('Radiance ID sent no sign-in code.');
        }
        $body = http_build_query([
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->redirectUri,
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'code_verifier' => (string) ($pending['verifier'] ?? ''),
        ], '', '&', PHP_QUERY_RFC3986);
        try {
            $r = $this->http->send('POST', (string) $this->discovery()['token_endpoint'], [
                'Content-Type' => 'application/x-www-form-urlencoded',
                'Accept' => 'application/json',
            ], $body, $this->timeout);
        } catch (TransportException $e) {
            throw new OidcException('Radiance ID could not be reached.', true, $e);
        }
        if ($r->status >= 500) {
            throw new OidcException('Radiance ID is not answering right now.', true);
        }
        $answer = $r->json();
        if (!$r->ok() || !is_string($answer['id_token'] ?? null)) {
            throw new OidcException('Radiance ID refused the sign-in code.');
        }
        $claims = $this->verify($answer['id_token'], (string) ($pending['nonce'] ?? ''));

        return [
            'claims' => $claims,
            'access_token' => is_string($answer['access_token'] ?? null) ? $answer['access_token'] : null,
            'id_token' => $answer['id_token'],
        ];
    }

    /**
     * Verifies an ID token issued for this app. An unknown key id makes the key set be fetched again once.
     *
     * @return array<string, mixed>
     */
    public function verify(string $idToken, ?string $nonce): array
    {
        try {
            return IdTokenVerifier::verify($idToken, $this->keys(), $this->issuer, $this->clientId, $nonce);
        } catch (OidcException $e) {
            if ($e->getMessage() !== 'No signing key matches the ID token.') {
                throw $e;
            }

            return IdTokenVerifier::verify($idToken, $this->keys(fresh: true), $this->issuer, $this->clientId, $nonce);
        }
    }

    /** @return array<string, mixed> the person behind an access token */
    public function userinfo(string $accessToken): array
    {
        $url = $this->discovery()['userinfo_endpoint'] ?? null;
        if (!is_string($url)) {
            throw new OidcException('Discovery has no userinfo_endpoint.', true);
        }
        try {
            $r = $this->http->send('GET', $url, ['Authorization' => 'Bearer ' . $accessToken, 'Accept' => 'application/json'], null, $this->timeout);
        } catch (TransportException $e) {
            throw new OidcException('Radiance ID could not be reached.', true, $e);
        }
        if ($r->status === 401) {
            throw new OidcException('The access token was refused.');
        }
        $data = $r->json();
        if (!$r->ok() || $data === null) {
            throw new OidcException('Radiance ID returned an unexpected answer.', true);
        }

        return $data;
    }

    /** Radiance ID's sign-out address, or null when it lists none */
    public function endSessionUrl(string $postLogoutRedirectUri, ?string $idTokenHint = null): ?string
    {
        $url = $this->discovery()['end_session_endpoint'] ?? null;
        if (!is_string($url)) {
            return null;
        }
        $q = ['client_id' => $this->clientId, 'post_logout_redirect_uri' => $postLogoutRedirectUri];
        if ($idTokenHint !== null) {
            $q['id_token_hint'] = $idTokenHint;
        }

        return $url . (str_contains($url, '?') ? '&' : '?') . http_build_query($q, '', '&', PHP_QUERY_RFC3986);
    }

    public static function pkceChallenge(string $verifier): string
    {
        return IdTokenVerifier::base64UrlEncode(hash('sha256', $verifier, true));
    }

    /** @return array<mixed> */
    private function getJson(string $url): array
    {
        try {
            $r = $this->http->send('GET', $url, ['Accept' => 'application/json'], null, $this->timeout);
        } catch (TransportException $e) {
            throw new OidcException('Radiance ID could not be reached.', true, $e);
        }
        $data = $r->json();
        if (!$r->ok() || $data === null) {
            throw new OidcException('Radiance ID returned an unexpected answer.', true);
        }

        return $data;
    }

    private function cacheKey(string $what): string
    {
        return 'radiance-id:' . $what . ':' . substr(hash('sha256', $this->issuer), 0, 32);
    }

    /**
     * @template T
     * @param callable(): T $make
     * @return T
     */
    private function remember(string $what, callable $make): mixed
    {
        $now = time();
        if (isset($this->memory[$what]) && $now - $this->memory[$what]['at'] < 3600) {
            return $this->memory[$what]['value'];
        }
        if ($this->cache !== null) {
            $cached = ($this->cache['get'])($this->cacheKey($what));
            if (is_array($cached)) {
                $this->memory[$what] = ['at' => $now, 'value' => $cached];

                return $cached;
            }
        }
        $value = $make();
        $this->memory[$what] = ['at' => $now, 'value' => $value];
        if ($this->cache !== null) {
            ($this->cache['set'])($this->cacheKey($what), $value, 3600);
        }

        return $value;
    }
}
