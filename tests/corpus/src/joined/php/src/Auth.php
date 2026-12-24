<?php

namespace Example\Shop;

final class Auth
{
    public function sign(string $text, string $key): string
    {
        return hash_hmac('sha512', $text, $key); // ships: yes
    }

    public function store(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID); // ships: yes
    }
}
