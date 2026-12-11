<?php

declare(strict_types=1);

namespace Radiance\Sdk\Board;

use Radiance\Sdk\Http\CurlTransport;
use Radiance\Sdk\Http\Transport;
use Radiance\Sdk\Http\TransportException;

/**
 * Radiance Board REST API (/api/v1) for apps that report their work to the Board. A token is a personal access token
 * from Board → Settings → API tokens; it acts as its owner in one organization. The full contract is the Board's own
 * GET /api/v1/openapi.json.
 *
 *     $board = new Client(getenv('BOARD_TOKEN'));
 *     $card = $board->createCard(108, 'Nightly backup failed', 'The 03:00 run exited 1. Done when it runs.', ['priority' => 'high']);
 *     $board->comment($card['id'], 'Log: /srv/data/backups/run.log');
 */
final class Client
{
    public const BASE_URL = 'https://board.radianceph.com/api/v1';

    private readonly string $base;

    private Transport $http;

    public function __construct(private readonly string $token, string $base = self::BASE_URL, ?Transport $transport = null, private readonly float $timeout = 20.0)
    {
        $this->base = rtrim(trim($base), '/');
        if ($token === '' || !preg_match('#^(https://|http://(127\.0\.0\.1|localhost)(:\d+)?/)#', $this->base . '/')) {
            throw new \InvalidArgumentException('A token and an https:// API address are required.');
        }
        $this->http = $transport ?? CurlTransport::orStreams();
    }

    /**
     * Any call: request('GET', 'boards/18'), request('PATCH', 'cards/5', ['priority' => 'high']).
     *
     * @param array<string, mixed>|null $body JSON body
     * @param array<string, scalar> $query
     * @return array<mixed> the whole answer ({data} or {data, meta})
     */
    public function request(string $method, string $path, ?array $body = null, array $query = []): array
    {
        $url = $this->base . '/' . ltrim($path, '/');
        if ($query !== []) {
            $url .= '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }
        $headers = ['Authorization' => 'Bearer ' . $this->token, 'Accept' => 'application/json'];
        $json = null;
        if ($body !== null) {
            $headers['Content-Type'] = 'application/json';
            $json = $body === [] ? '{}' : json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        }

        return $this->send($method, $url, $headers, $json);
    }

    /**
     * @param array<string, string> $headers
     * @return array<mixed>
     */
    private function send(string $method, string $url, array $headers, ?string $body): array
    {
        try {
            $r = $this->http->send($method, $url, $headers, $body, $this->timeout);
        } catch (TransportException $e) {
            throw new BoardException('The Board could not be reached: ' . $e->getMessage(), 0, null, null, $e);
        }
        $data = $r->json() ?? [];
        if (!$r->ok()) {
            $retry = $r->header('retry-after');
            throw new BoardException(
                is_string($data['message'] ?? null) ? $data['message'] : 'HTTP ' . $r->status,
                $r->status,
                is_array($data['errors'] ?? null) ? $data['errors'] : null,
                $retry !== null && ctype_digit($retry) ? (int) $retry : null,
            );
        }

        return $data;
    }

    /** @return array<string, mixed> */
    private function data(array $answer): array
    {
        return is_array($answer['data'] ?? null) ? $answer['data'] : $answer;
    }

    /** @return array<string, mixed> the token's owner */
    public function me(): array
    {
        return $this->data($this->request('GET', 'me'));
    }

    /** @return array<mixed> {data, meta} */
    public function projects(int $page = 1): array
    {
        return $this->request('GET', 'projects', query: ['page' => $page]);
    }

    /** @return array<mixed> {data, meta} */
    public function boards(?int $projectId = null, int $page = 1): array
    {
        return $this->request('GET', 'boards', query: array_filter(['project_id' => $projectId, 'page' => $page], static fn ($v) => $v !== null));
    }

    /** @return array<string, mixed> one board with its lists, labels, custom fields and members */
    public function board(int $id): array
    {
        return $this->data($this->request('GET', "boards/{$id}"));
    }

    /**
     * @param array<string, scalar> $filters q, label, assignee, priority, page, per_page ...
     * @return array<mixed> {data, meta}
     */
    public function cards(int $boardId, array $filters = []): array
    {
        return $this->request('GET', "boards/{$boardId}/cards", query: $filters);
    }

    /** @return array<mixed> {data, meta}: open cards assigned to the token's owner */
    public function myCards(int $page = 1): array
    {
        return $this->request('GET', 'my/cards', query: ['page' => $page]);
    }

    /** @return array<string, mixed> */
    public function card(int $id): array
    {
        return $this->data($this->request('GET', "cards/{$id}"));
    }

    /**
     * A card at the end of a list. The description says the goal and when the card is done.
     *
     * @param array<string, mixed> $fields assignee_ids, label_ids, priority, start_on, due_on, percent_done, custom_fields
     * @return array<string, mixed>
     */
    public function createCard(int $listId, string $title, string $description, array $fields = []): array
    {
        return $this->data($this->request('POST', "lists/{$listId}/cards", ['title' => $title, 'description' => $description] + $fields));
    }

    /**
     * @param array<string, mixed> $fields
     * @return array<string, mixed>
     */
    public function updateCard(int $id, array $fields): array
    {
        return $this->data($this->request('PATCH', "cards/{$id}", $fields));
    }

    /** @return array<string, mixed> */
    public function moveCard(int $id, int $listId, ?int $position = null): array
    {
        return $this->data($this->request('POST', "cards/{$id}/move", array_filter(['list_id' => $listId, 'position' => $position], static fn ($v) => $v !== null)));
    }

    /** @return array<string, mixed> */
    public function comment(int $cardId, string $body): array
    {
        return $this->data($this->request('POST', "cards/{$cardId}/comments", ['body' => $body]));
    }

    /**
     * @param list<string> $items
     * @return array<string, mixed>
     */
    public function addChecklist(int $cardId, string $title, array $items = []): array
    {
        return $this->data($this->request('POST', "cards/{$cardId}/checklists", ['title' => $title, 'items' => $items]));
    }

    /** @return array<string, mixed> */
    public function attach(int $cardId, string $fileName, string $bytes, string $mime = 'application/octet-stream'): array
    {
        $boundary = '----radiance' . bin2hex(random_bytes(12));
        $safe = str_replace(['"', "\r", "\n"], '_', $fileName);
        $body = "--{$boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{$safe}\"\r\nContent-Type: {$mime}\r\n\r\n{$bytes}\r\n--{$boundary}--\r\n";

        return $this->data($this->send('POST', $this->base . "/cards/{$cardId}/attachments", [
            'Authorization' => 'Bearer ' . $this->token,
            'Accept' => 'application/json',
            'Content-Type' => "multipart/form-data; boundary={$boundary}",
        ], $body));
    }

    /** @return array<string, mixed> */
    public function requestReview(int $cardId): array
    {
        return $this->data($this->request('POST', "cards/{$cardId}/review/request", []));
    }

    /** @return array<string, mixed> refused while the card waits for a reviewer's approval */
    public function done(int $cardId): array
    {
        return $this->data($this->request('POST', "cards/{$cardId}/done", []));
    }

    /** @return array<mixed> */
    public function search(string $q, int $page = 1): array
    {
        return $this->request('GET', 'search', query: ['q' => $q, 'page' => $page]);
    }
}
