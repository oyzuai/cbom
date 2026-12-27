#!/usr/bin/env python3
"""python3 comparison/test_compare.py"""

import unittest

import compare


def document(*names, **more):
    return {"components": [{"type": "cryptographic-asset", "name": name, **more} for name in names]}


class Names(unittest.TestCase):
    def test_every_spelling_counts(self):
        found = compare.algorithms(document("Rijndael", "sha256", "ECDHE", "Curve25519", "HMAC-SHA1", "Argon2id"))
        self.assertEqual(found, {"AES", "SHA-256", "ECDH", "X25519", "HMAC", "SHA-1", "Argon2"})

    def test_a_name_for_several_counts_for_all(self):
        self.assertEqual(compare.algorithms(document("SHA-2")), {"SHA-256", "SHA-512"})
        self.assertEqual(compare.algorithms(document("EC")), {"ECDH", "ECDSA"})

    def test_what_only_looks_alike_does_not_count(self):
        self.assertEqual(compare.algorithms(document("bcrypt", "SHA3-256")), {"bcrypt"})
        self.assertNotIn("SHA-1", compare.algorithms(document("SHA-1024")))
        self.assertNotIn("DH", compare.algorithms(document("ECDH")))

    def test_the_exact_name_wins_over_its_family(self):
        family = {"algorithmProperties": {"algorithmFamily": "SHA-2"}}
        self.assertEqual(compare.algorithms(document("SHA-256", cryptoProperties=family)), {"SHA-256"})
        self.assertEqual(compare.algorithms(document("ECDH-P-256")), {"ECDH"})
        self.assertEqual(compare.algorithms(document("ECDSA-P384")), {"ECDSA"})
        self.assertEqual(compare.algorithms(document("EC-P-256")), {"ECDH", "ECDSA"})
        self.assertEqual(compare.algorithms(document("RSAES-OAEP")), {"RSA"})

    def test_the_family_counts_too(self):
        about = {"algorithmProperties": {"algorithmFamily": "ChaCha20"}}
        self.assertEqual(compare.algorithms(document("a stream cipher", cryptoProperties=about)), {"ChaCha20"})

    def test_certificates_and_libraries_are_no_algorithms(self):
        self.assertEqual(compare.algorithms(document("RSA", cryptoProperties={"assetType": "certificate"})), set())
        self.assertEqual(compare.algorithms({"components": [{"type": "library", "name": "aes"}]}), set())


class Documents(unittest.TestCase):
    def test_a_line_in_the_place_is_moved_out(self):
        places = [{"location": "src/a.c:12"}, {"location": "src/b.c", "line": 3}, {"location": "C:x"}]
        one = document("AES", evidence={"occurrences": places})
        compare.split_line(one)
        self.assertEqual(places, [{"location": "src/a.c", "line": 12}, {"location": "src/b.c", "line": 3}, {"location": "C:x"}])

    def test_two_documents_become_one_without_a_clash(self):
        first, second = document("AES"), document("RSA")
        first["components"][0]["bom-ref"] = second["components"][0]["bom-ref"] = "1"
        joined = compare.join([first, second])["components"]
        self.assertEqual([part["name"] for part in joined], ["AES", "RSA"])
        self.assertNotEqual(joined[0]["bom-ref"], joined[1]["bom-ref"])


class Answers(unittest.TestCase):
    def test_every_answer_has_a_spelling(self):
        for product in compare.load("products.json").values():
            self.assertLessEqual(set(product["answers"]), set(compare.SPELLED))


class Page(unittest.TestCase):
    def test_the_page_is_what_the_numbers_say(self):
        text = compare.PAGE.read_text()
        self.assertEqual(text, compare.page(text))


if __name__ == "__main__":
    unittest.main()
