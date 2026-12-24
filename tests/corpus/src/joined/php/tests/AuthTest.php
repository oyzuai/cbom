<?php

namespace Example\Shop\Tests;

use Example\Shop\Auth;

final class AuthTest
{
    public function testSign(): bool
    {
        $key = openssl_encrypt('key', 'aes-128-ctr', 'k', 0, 'i'); // ships: not-found
        return (new Auth())->sign('text', $key) !== '';
    }
}
