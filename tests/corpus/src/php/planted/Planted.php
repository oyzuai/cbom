<?php

declare(strict_types=1);

namespace Example;

use Firebase\JWT\JWT;
use phpseclib3\Crypt\AES as Cipher;
use phpseclib3\Crypt\RSA;

/** Uses each algorithm once. Its comments name others: md5(), RC2, Twofish. */
final class Planted
{
    private const DIGEST = 'sha' . '384';
    private string $cipher = 'aes-256-gcm';

    public function ciphers(string $text, string $key, string $iv): array
    {
        $tag = '';
        $legacy = "des-ede3-cbc";
        return [
            openssl_encrypt($text, $this->cipher, $key, OPENSSL_RAW_DATA, $iv, $tag),
            \openssl_encrypt($text, $legacy, $key, 0, 'abcdefgh'),
            sodium_crypto_secretbox($text, str_repeat('n', 24), $key),
            sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($text, '', str_repeat('n', 24), $key),
        ];
    }

    public function library(string $key): Cipher
    {
        $cipher = new Cipher('ctr');
        $cipher->setKeyLength(128);
        $cipher->setKey($key);
        return $cipher;
    }

    public function digests(string $text): array
    {
        return [
            md5($text),
            array_map('sha1', [$text]),
            hash('sha256', $text),
            hash(algo: self::DIGEST, data: $text),
            hash_hmac('sha512', $text, 'key'),
            hash('crc32b', $text),
            sodium_crypto_generichash($text),
        ];
    }

    public function signatures(string $text): array
    {
        $rsa = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $curve = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'secp384r1',
        ]);
        $pair = sodium_crypto_sign_keypair();
        openssl_sign($text, $signature, $rsa, OPENSSL_ALGO_SHA256);
        return [$rsa, $curve, sodium_crypto_sign_detached($text, sodium_crypto_sign_secretkey($pair))];
    }

    public function token(array $claims, string $key): string
    {
        return JWT::encode($claims, $key, 'ES256');
    }

    public function larger(): object
    {
        return RSA::createKey(4096);
    }

    public function exchange(string $secret, string $public): string
    {
        return sodium_crypto_scalarmult($secret, $public);
    }

    public function passwords(string $password): array
    {
        return [
            password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]),
            password_hash($password, PASSWORD_ARGON2ID),
            hash_pbkdf2('sha256', $password, 'salt', 1000, 32),
            hash_hkdf('sha256', $password, 32),
        ];
    }

    public function fetch(): mixed
    {
        $context = stream_context_create(['ssl' => [
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
        ]]);
        return file_get_contents('https://example.com/', false, $context);
    }

    /** What is chosen elsewhere is not known. */
    public function chosen(string $name, string $text): string
    {
        return hash($name, $text);
    }
}
