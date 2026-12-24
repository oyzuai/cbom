"""A program that comes with the packages that it needs."""

import hashlib

import helper


def main() -> None:
    data = hashlib.sha256(b"data").digest()
    print(helper.checksum(data), helper.tag(data, "sha1"))


if __name__ == "__main__":
    main()
