<?php

declare(strict_types=1);

namespace Radiance\Sdk\Http;

final class Response
{
    /** @param array<string, string> $headers lower-case names */
    public function __construct(
        public readonly int $status,
        public readonly string $body,
        public readonly array $headers = [],
    ) {
    }

    public function ok(): bool
    {
        return $this->status >= 200 && $this->status < 300;
    }

    /** @return array<mixed>|null the body as a JSON object or list, null when it is not one */
    public function json(): ?array
    {
        $v = json_decode($this->body, true);

        return is_array($v) ? $v : null;
    }

    public function header(string $name): ?string
    {
        return $this->headers[strtolower($name)] ?? null;
    }
}
