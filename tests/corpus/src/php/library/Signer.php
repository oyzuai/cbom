<?php

namespace Acme\Sign;

final class Signer
{
    public static function digest(string $text): string
    {
        return hash('sha512/256', $text);
    }
}
