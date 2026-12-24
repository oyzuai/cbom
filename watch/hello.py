"""What the first TLS message of a client offers. When nobody chose anything, that
is what the library does by default.

As a program it runs in the box. It gets a list of settings for the environment and the
command of a client, which it starts with each of them and a port to connect to. It
prints the bytes that the client sends. They are taken apart outside, by `read`."""

import json
import os
import socket
import subprocess
import sys

GROUPS = {
    23: "P-256", 24: "P-384", 25: "P-521", 29: "X25519", 30: "X448", 41: "SM2",
    256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
    512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
    4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
    4590: "SM2MLKEM768",
}
VERSIONS = {0x0301: "1.0", 0x0302: "1.1", 0x0303: "1.2", 0x0304: "1.3"}


def is_filler(number):
    """Numbers without a meaning, which some clients send so that servers get used to them."""
    return number & 0x0F0F == 0x0A0A and number >> 8 == number & 0xFF


def numbers(data):
    return [int.from_bytes(data[at : at + 2]) for at in range(0, len(data) - 1, 2)]


def named(found, names):
    return [names.get(one, f"0x{one:04x}") for one in found if not is_filler(one)]


def read(record):
    """The client's first message, in the record that it came in."""
    if len(record) < 44 or record[0] != 22 or record[5] != 1:
        raise ValueError("this isn't how a TLS client begins")
    at = 5 + 4 + 2 + 32
    at += 1 + record[at]
    length = int.from_bytes(record[at : at + 2])
    suites = numbers(record[at + 2 : at + 2 + length])
    at += 2 + length
    at += 1 + record[at]
    end = at + 2 + int.from_bytes(record[at : at + 2])
    at += 2
    offer = {"groups": [], "versions": [], "signatures": []}
    offer["suites"] = [f"0x{one:04x}" for one in suites if not is_filler(one)]
    while at + 4 <= end:
        kind, length = numbers(record[at : at + 4])
        body = record[at + 4 : at + 4 + length]
        at += 4 + length
        if kind == 10:
            offer["groups"] = named(numbers(body[2:]), GROUPS)
        elif kind == 13:
            offer["signatures"] = named(numbers(body[2:]), {})
        elif kind == 43:
            offer["versions"] = named(numbers(body[1:]), VERSIONS)
    return offer


def exactly(connection, length):
    data = b""
    while len(data) < length:
        more = connection.recv(length - len(data))
        if not more:
            raise EOFError
        data += more
    return data


def sent(command, settings):
    env = {**os.environ, **settings}
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = str(server.getsockname()[1])
        child = subprocess.Popen(command + [port], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            while True:
                try:
                    server.settimeout(1)
                    connection, _ = server.accept()
                    break
                except TimeoutError:
                    # A setting it doesn't take ends some programs at once.
                    if child.poll() is not None:
                        return None
            with connection:
                connection.settimeout(60)
                head = exactly(connection, 5)
                return head + exactly(connection, int.from_bytes(head[3:5]))
        finally:
            child.kill()
            child.wait()


if __name__ == "__main__":
    for settings in json.loads(sys.argv[1]):
        record = sent(sys.argv[2:], settings)
        print(record.hex() if record else "nothing", flush=True)
