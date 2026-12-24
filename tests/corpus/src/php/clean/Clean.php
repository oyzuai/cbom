<?php

namespace Example\Clean;

/** Names cryptography and uses none: md5($a), openssl_encrypt(). */
class Clean
{
    // hash('sha256', 'a')
    private const HELP = "Call md5('a') or openssl_encrypt(\$text, 'aes-256-gcm')";

    public function texts(string $name): array
    {
        $text = <<<TEXT
            hash('sha1', $name) of {$this->help()}
            TEXT;
        $plain = <<<'TEXT'
        sodium_crypto_secretbox($a)
        TEXT;
        return [$text, $plain, hash('crc32b', $name), self::HELP, 'aes-128-cbc'];
    }

    public function help(): string
    {
        return $this->md5('a') . \Example\Clean\sha1('b') . Hash::make('c') . md5('d');
    }

    /** A method of its own. */
    private function md5(string $text): string
    {
        return strrev($text);
    }
}

function sha1(string $text): string
{
    return strrev($text);
}

function md5(string $text): string
{
    return strrev($text);
}

final class Hash
{
    public static function make(string $text): string
    {
        return $text;
    }
}
?>
<p>md5('a') and <?= htmlspecialchars('sha1') ?> are only words here.</p>
