<?php

declare(strict_types=1);

namespace Radiance\Sdk\Id\Laravel;

use Illuminate\Support\Str;
use Laravel\Socialite\Two\AbstractProvider;
use Laravel\Socialite\Two\InvalidStateException;
use Laravel\Socialite\Two\ProviderInterface;
use Laravel\Socialite\Two\User;
use Radiance\Sdk\Id\Client;
use Radiance\Sdk\Id\OidcException;

/**
 * Sign in with Radiance ID through Laravel Socialite (needs laravel/socialite). Socialite keeps the state and the PKCE
 * verifier; the nonce, discovery, code exchange and ID token checks come from {@see Client}.
 *
 * config/services.php:
 *     'radiance_id' => ['client_id' => env('RADIANCE_ID_CLIENT_ID'), 'client_secret' => env('RADIANCE_ID_CLIENT_SECRET'),
 *                       'redirect' => env('RADIANCE_ID_REDIRECT_URI'), 'issuer' => env('RADIANCE_ID_ISSUER', Client::ISSUER)],
 * AppServiceProvider::boot():
 *     Socialite::extend('radiance-id', fn ($app) => Socialite::buildProvider(RadianceIdProvider::class, config('services.radiance_id')));
 * Routes: Socialite::driver('radiance-id')->redirect() and ->user() (getId() is the stable `sub`).
 */
class RadianceIdProvider extends AbstractProvider implements ProviderInterface
{
    /** @var list<string> */
    protected $scopes = ['openid', 'email', 'profile'];

    protected $scopeSeparator = ' ';

    protected $encodingType = PHP_QUERY_RFC3986;

    protected $usesPKCE = true;

    private ?Client $client = null;

    public function client(): Client
    {
        return $this->client ??= new Client(
            clientId: $this->clientId,
            clientSecret: $this->clientSecret,
            redirectUri: $this->redirectUrl,
            issuer: (string) (config('services.radiance_id.issuer') ?: Client::ISSUER),
            cache: [
                'get' => static fn (string $k): mixed => cache()->get($k),
                'set' => static fn (string $k, mixed $v, int $ttl): mixed => $v === null ? cache()->forget($k) : cache()->put($k, $v, $ttl),
            ],
        );
    }

    public function redirect()
    {
        $nonce = Str::random(40);
        $this->request->session()->put('radiance_id_nonce', $nonce);
        $this->with(['nonce' => $nonce]);

        return parent::redirect();
    }

    protected function getAuthUrl($state)
    {
        return $this->buildAuthUrlFromBase((string) $this->client()->discovery()['authorization_endpoint'], $state);
    }

    protected function getTokenUrl()
    {
        return (string) $this->client()->discovery()['token_endpoint'];
    }

    public function user()
    {
        if ($this->hasInvalidState()) {
            throw new InvalidStateException();
        }
        $nonce = $this->request->session()->pull('radiance_id_nonce');
        $code = $this->getCode();
        if (empty($code)) {
            throw new OidcException('Radiance ID sent no sign-in code.');
        }
        $response = $this->getAccessTokenResponse($code);
        if (!is_string($response['id_token'] ?? null)) {
            throw new OidcException('Radiance ID sent no ID token.');
        }
        $claims = $this->client()->verify($response['id_token'], is_string($nonce) ? $nonce : '');
        $this->user = $this->mapUserToObject($claims);

        return $this->user->setToken($response['access_token'] ?? '');
    }

    protected function getUserByToken($token)
    {
        return $this->client()->userinfo((string) $token);
    }

    /** @param array<string, mixed> $user */
    protected function mapUserToObject(array $user)
    {
        $email = is_string($user['email'] ?? null) ? $user['email'] : null;
        $name = $user['name'] ?? $user['preferred_username'] ?? ($email !== null ? Str::before($email, '@') : null);

        return (new User())->setRaw($user)->map([
            'id' => $user['sub'],
            'name' => is_string($name) ? $name : 'Radiance user',
            'email' => $email,
            'avatar' => is_string($user['picture'] ?? null) ? $user['picture'] : null,
        ]);
    }
}
