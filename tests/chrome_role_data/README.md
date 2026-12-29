# Where these certificates come from

`explicit-curve-ca.der` is the DER decoded from `test/certs/ca-cert-ec-explicit.pem`
in OpenSSL 3.5.3. OpenSSL is under the Apache License 2.0.
[Upstream fixture](https://github.com/openssl/openssl/blob/openssl-3.5.3/test/certs/ca-cert-ec-explicit.pem) ·
[OpenSSL license](https://github.com/openssl/openssl/blob/openssl-3.5.3/LICENSE.txt)

`explicit-compressed.der` is a modified copy of the OpenSSL fixture with a
compressed base point and the original signature bytes.

The others were made for these tests. There are no private keys here.
