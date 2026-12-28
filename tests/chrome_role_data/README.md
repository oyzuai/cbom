# Where these certificates come from

`explicit-curve-ca.der` is `test/certs/ca-cert-ec-explicit.pem` of
[OpenSSL](https://github.com/openssl/openssl), in binary form. OpenSSL is under the
[Apache License 2.0](https://github.com/openssl/openssl/blob/master/LICENSE.txt), as
this project is. `explicit-compressed.der` is the same certificate with a shorter
encoding of the base point.

The others were made for these tests. There are no private keys here.
