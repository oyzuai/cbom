# Chrome's March 2027 plan for P-256 CA certificates

Chrome plans to stop trusting ECDSA P-256 CA keys on March 15, 2027, in chains that end
in the Chrome Root Store. Locally trusted private CAs are outside the plan. Google separately
encourages sites to migrate their server keys and use X25519MLKEM768 for key agreement.
[Google's announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/),
updated December 11, 2026 and read December 27, 2026.

```sh
oyzu-cbom scan --format sarif --output chrome-p256.sarif PATH
```

Use a folder, image archive or package as `PATH`. Look for the `chrome-p256-plan` notes.
They show P-256 CA keys, certificates with matched or possible P-256 issuers, and server-key
migration advice. A bundle gets a note with counts.

The scan cannot tell whether a chain ends in the Chrome Root Store, which certificate a
server sends, or whether a file is used. See [the output fields](output.md#chromes-p-256-plan).
