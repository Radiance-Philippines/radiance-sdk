<?php

declare(strict_types=1);

namespace Radiance\Sdk\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Radiance\Sdk\Id\Client;
use Radiance\Sdk\Id\IdTokenVerifier;
use Radiance\Sdk\Id\OidcException;

final class IdTest extends TestCase
{
    private const ISS = 'https://id.example.test';
    private const NOW = 1800000000.0;

    private static \OpenSSLAsymmetricKey $key;

    /** @var array<string, string> */
    private static array $jwk;

    public static function setUpBeforeClass(): void
    {
        // a throwaway key made for this run: no private key is ever committed
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($key);
        self::$key = $key;
        $d = openssl_pkey_get_details($key)['rsa'];
        self::$jwk = ['kty' => 'RSA', 'kid' => 'k1', 'alg' => 'RS256', 'use' => 'sig',
            'n' => IdTokenVerifier::base64UrlEncode($d['n']), 'e' => IdTokenVerifier::base64UrlEncode($d['e'])];
    }

    /** @param array<string, mixed> $payload */
    private static function token(array $payload, array $header = ['alg' => 'RS256', 'kid' => 'k1']): string
    {
        $h = IdTokenVerifier::base64UrlEncode((string) json_encode($header));
        $p = IdTokenVerifier::base64UrlEncode((string) json_encode($payload));
        openssl_sign("{$h}.{$p}", $sig, self::$key, OPENSSL_ALGO_SHA256);

        return "{$h}.{$p}." . IdTokenVerifier::base64UrlEncode($sig);
    }

    /** @return array<string, mixed> */
    private static function payload(array $over = []): array
    {
        return $over + ['iss' => self::ISS, 'aud' => 'board', 'sub' => '42', 'exp' => self::NOW + 300.412, 'iat' => self::NOW - 1.5,
            'nonce' => 'n0nce', 'email' => 'a@b.ph', 'email_verified' => true];
    }

    private static function verify(string $jwt, ?string $nonce = 'n0nce'): array
    {
        return IdTokenVerifier::verify($jwt, [self::$jwk], self::ISS, 'board', $nonce, self::NOW);
    }

    public function testAGoodTokenGivesItsClaims(): void
    {
        $c = self::verify(self::token(self::payload()));
        self::assertSame('42', $c['sub']);
        self::assertSame('a@b.ph', $c['email']);
    }

    public function testPemFromJwkMatchesOpenssl(): void
    {
        $pem = openssl_pkey_get_details(self::$key)['key'];
        self::assertSame(trim($pem), trim(IdTokenVerifier::pemFromJwk(self::$jwk)));
    }

    public function testPkceMatchesTheRfcExample(): void
    {
        self::assertSame('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', Client::pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));
    }

    public function testOnlyRs256IsRead(): void
    {
        $this->expectExceptionMessage('RS256');
        self::verify(self::token(self::payload(), ['alg' => 'none']));
    }

    public function testAChangedPayloadBreaksTheSignature(): void
    {
        [$h, , $s] = explode('.', self::token(self::payload()));
        $p = IdTokenVerifier::base64UrlEncode((string) json_encode(self::payload(['sub' => '1'])));
        $this->expectExceptionMessage('signature is not valid');
        self::verify("{$h}.{$p}.{$s}");
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function badClaims(): iterable
    {
        yield 'issuer' => [['iss' => 'https://evil.test'], 'issued by someone else'];
        yield 'audience' => [['aud' => 'other'], 'not issued for this app'];
        yield 'two audiences, no azp' => [['aud' => ['board', 'x']], 'authorized party'];
        yield 'expired' => [['exp' => self::NOW - 61], 'expired'];
        yield 'future' => [['iat' => self::NOW + 120], 'not valid yet'];
        yield 'nonce' => [['nonce' => 'other'], 'nonce'];
        yield 'subject' => [['sub' => ''], 'no subject'];
    }

    #[DataProvider('badClaims')]
    public function testClaimsAreChecked(array $over, string $message): void
    {
        $this->expectException(OidcException::class);
        $this->expectExceptionMessage($message);
        self::verify(self::token(self::payload($over)));
    }

    public function testASignInFinishes(): void
    {
        $discovery = ['issuer' => self::ISS, 'authorization_endpoint' => self::ISS . '/oauth/authorize', 'token_endpoint' => self::ISS . '/oauth/token',
            'jwks_uri' => self::ISS . '/oauth/jwks', 'userinfo_endpoint' => self::ISS . '/oauth/userinfo'];
        $nonce = null;
        $http = new FakeTransport([
            FakeTransport::json(200, $discovery),
            FakeTransport::json(200, ['keys' => [self::$jwk]]),
        ]);
        $id = new Client('board', 'secret', 'https://board.test/cb', self::ISS, transport: $http);
        [$url, $pending] = $id->start();
        parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
        self::assertStringStartsWith(self::ISS . '/oauth/authorize?', $url);
        self::assertSame(['code', 'board', 'https://board.test/cb', 'openid email profile', 'S256'], [$q['response_type'], $q['client_id'], $q['redirect_uri'], $q['scope'], $q['code_challenge_method']]);
        self::assertSame(Client::pkceChallenge($pending['verifier']), $q['code_challenge']);

        // the token answer is made with the nonce this sign-in sent, at the real time
        $token = self::token(self::payload(['nonce' => $pending['nonce'], 'exp' => time() + 300, 'iat' => time()]));
        $http2 = new FakeTransport([
            FakeTransport::json(200, $discovery),
            function (string $m, string $u, array $h, ?string $b) use ($pending, $token) {
                parse_str((string) $b, $form);
                self::assertSame([self::ISS . '/oauth/token', 'authorization_code', 'the-code', $pending['verifier']], [$u, $form['grant_type'], $form['code'], $form['code_verifier']]);

                return FakeTransport::json(200, ['id_token' => $token, 'access_token' => 'at']);
            },
            FakeTransport::json(200, ['keys' => [self::$jwk]]),
        ]);
        $id2 = new Client('board', 'secret', 'https://board.test/cb', self::ISS, transport: $http2);
        $user = $id2->finish($pending, $pending['state'], 'the-code');
        self::assertSame('42', $user['claims']['sub']);
        self::assertSame('at', $user['access_token']);
    }

    public function testAWrongStateIsRefusedBeforeAnyCall(): void
    {
        $http = new FakeTransport([]);
        $id = new Client('board', 'secret', 'https://board.test/cb', self::ISS, transport: $http);
        try {
            $id->finish(['state' => 'a', 'nonce' => 'n', 'verifier' => 'v'], 'b', 'code');
            self::fail('no exception');
        } catch (OidcException $e) {
            self::assertFalse($e->upstream);
        }
        self::assertSame([], $http->sent);
    }

    public function testAnUnreachableIssuerIsUpstream(): void
    {
        $id = new Client('board', 'secret', 'https://board.test/cb', self::ISS, transport: new FakeTransport([null]));
        try {
            $id->discovery();
            self::fail('no exception');
        } catch (OidcException $e) {
            self::assertTrue($e->upstream);
        }
    }
}
