<?php
// Shows that what was planted works, without the two libraries.
require __DIR__ . '/planted/Planted.php';
require __DIR__ . '/clean/Clean.php';
$planted = new Example\Planted();
$key = str_repeat('k', 32);
foreach ($planted->ciphers('text', $key, 'abcdefghijkl') as $result) {
    assert($result !== false);
}
$planted->digests('text');
$planted->signatures('text');
$planted->exchange(random_bytes(32), sodium_crypto_box_publickey(sodium_crypto_box_keypair()));
$planted->passwords('password');
$planted->chosen('sha256', 'text');
echo implode("\n", (new Example\Clean\Clean())->texts('a')), "\n";
