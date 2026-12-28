#!/usr/bin/env python3
"""python3 scoreboard/test_scoreboard.py"""

import unittest

import scoreboard

KNOWN = {
    name.upper(): name
    for name in ("AES", "DSA", "ECDH", "ECDSA", "HMAC", "PBKDF2", "RSA", "SHA-1", "SHA-256", "SHA-3", "3DES", "RC4")
}


class Names(unittest.TestCase):
    def count(self, names, answers):
        return scoreboard.count(names, answers, KNOWN)

    def test_modes_and_sizes_are_the_same_algorithm(self):
        names = ["AES-128-CBC", "aes", "RSAES-OAEP", "SHA3-256", "DSA-1024"]
        self.assertEqual(self.count(names, ["AES", "RSA", "SHA-3", "DSA"]), ({"AES", "RSA", "SHA-3", "DSA"}, set()))

    def test_two_in_one(self):
        found, wrong = self.count(["PBKDF2-HMAC-SHA-1"], ["PBKDF2", "HMAC", "SHA-1"])
        self.assertEqual((found, wrong), ({"PBKDF2", "HMAC", "SHA-1"}, set()))

    def test_a_hash_without_its_dash(self):
        self.assertEqual(self.count(["DSA-SHA1", "SHA256"], ["DSA", "SHA-1", "SHA-256"]), ({"DSA", "SHA-1", "SHA-256"}, set()))

    def test_a_name_for_several_counts_for_those_that_are_there(self):
        self.assertEqual(self.count(["EC"], ["ECDH", "AES"]), ({"ECDH"}, set()))
        self.assertEqual(self.count(["EC-P-256"], ["ECDH", "ECDSA"]), ({"ECDH", "ECDSA"}, set()))
        self.assertEqual(self.count(["EC"], ["AES"]), (set(), {"EC"}))

    def test_what_is_not_there_is_wrong(self):
        self.assertEqual(self.count(["RC4", "Whirlpool", "SHA-256"], ["SHA-256"]), ({"SHA-256"}, {"RC4", "Whirlpool"}))

    def test_what_says_nothing_is_neither(self):
        self.assertEqual(self.count(["PRNG", "signatureAlgorithm", "Unknown cipher-CBC"], ["AES"]), (set(), set()))


class Page(unittest.TestCase):
    def test_the_page_is_what_the_numbers_say(self):
        self.assertEqual(scoreboard.PAGE.read_text(), scoreboard.page())


if __name__ == "__main__":
    unittest.main()
