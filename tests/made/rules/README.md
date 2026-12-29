# Root certificate used by the rules tests

`DigiCertGlobalRootCA.der` is DigiCert's published, self-signed DigiCert Global Root CA.
Its signature uses SHA-1 with RSA and its public modulus is 2048 bits.

- [DigiCert's list of trusted roots](https://knowledge.digicert.com/general-information/digicert-trusted-root-authority-certificates)
- [Download the DER certificate](https://cacerts.digicert.com/DigiCertGlobalRootCA.crt)
- File SHA-256 `4348a0e9444c78cb265e058d5e8944b4d84f9662bd26db257f8934a443c70161`

`weak-v0.2.0.cdx.json` is the output of the released v0.2.0 Windows x86-64
scanner at `a4f6c938`. Use the four lines of Python in
`rules_leave_scan_bytes_and_default_exit_alone` as `weak.py`, with LF line
endings and a final newline, then run:

```sh
oyzu-cbom scan --output weak-v0.2.0.cdx.json weak.py
```
