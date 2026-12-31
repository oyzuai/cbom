"""Write small, deterministic DNS master files and BIND settings for the corpus."""

# To generate a separate private-key sample with BIND 9.20.17:
# mkdir -p dnssec-samples
# dnssec-keygen -q -K dnssec-samples -a RSASHA256 -b 2048 example.
# cargo run --locked -- scan dnssec-samples/Kexample.+008+*.private

# To check real TSIG key files on Linux, use dnssec-keygen from BIND 9.11.37:
# dnssec-keygen -V
# umask 077
# sample=$(mktemp -d)
# key=$(dnssec-keygen -q -K "$sample" -a HMAC-SHA1 -b 160 -n HOST -T KEY example.)
# cargo run --locked -- scan "$sample/$key.key"
# cargo run --locked -- scan "$sample/$key.private"
# rm -r -- "$sample"

from base64 import b64encode
from pathlib import Path
from textwrap import wrap


out = Path(__file__).resolve().parent / "built"
out.mkdir(exist_ok=True)


def write(name, text):
    (out / name).write_bytes(text.encode("ascii"))


zone = """$ORIGIN example.
$TTL 1h
@ IN SOA ns hostmaster ( 1 1h 15m 1w 1h )
  IN NS ns
ns IN A 192.0.2.1
notes IN TXT "DS 12345 13 2; text, not a record"
"""
write("clean-dns.zone", zone)

# An RSA field has one length byte, the exponent, and a 1024-bit modulus.
# These are presentation fixtures. The key bytes and signature are test data.
rsa = b64encode(bytes.fromhex("03010001") + b"\x81" * 128).decode()
rsa_signature = b64encode(bytes(range(128))).decode()
p256 = b64encode(bytes(range(64))).decode()
ed25519 = b64encode(bytes(range(32))).decode()
parts = "\n    ".join(wrap(rsa, 52))
write("db.dnssec-example", zone + f"""@ 7200 IN DNSKEY 257 3 8 (
    {parts} ) ; public RSA key
  IN CDNSKEY 257 3 15 {ed25519}
child IN DS 12345 5 2 ( {'42' * 16} ; digest continued below
                         {'42' * 16} )
  3600 IN CDS 23456 13 4 {'13' * 48}
@ IN DNSKEY 256 3 13 {p256}
@ IN RRSIG DNSKEY 8 1 3600 20300101000000 20200101000000 12345 example. {rsa_signature}
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA IN NSEC3 1 0 0 - AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA A RRSIG
@ IN NSEC3PARAM 1 0 0 -
_443._tcp IN TLSA 3 1 2 {'23' * 64}
host IN SSHFP 4 2 {'34' * 32}
""")
write("planted-dnssec.conf", """/* Keys for this test alone. */
key "example." {
    secret "dGhpcy1pcy10ZXN0LWRhdGE=";
    algorithm hmac-md5;
};
""")
write("clean-dnssec.conf", 'view "external" IN { };\n')
