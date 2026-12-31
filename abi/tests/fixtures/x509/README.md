# WP16.5.3 X.509 test fixtures

Generated on the host with OpenSSL 3.0 by
`tools/wp1653_x509_fixtures.sh`; rerun that script to regenerate.
Certificates are stored as base64 text (`*.der.b64`) because the
repository is pushed through a UTF-8-only channel. Private keys were
throwaway, lived in a temp directory and were deleted; only public
certificates are committed. QAH has no openssl and never runs the
generator.

All certificates are valid 2026-01-01..2036-01-01 UTC unless noted.
Host tests (`abi/tests/x509.rs`) validate at 2028-06-01T00:00:00Z.
Chains were cross-checked with
`openssl verify -attime 1843430400 -purpose sslserver
-verify_hostname api.example.test`: positive chains verify OK,
pathLen/non-CA/wildcard negatives fail there too.

| Fixture | Meaning |
|---|---|
| `root`, `inter`, `leaf` | EC P-256 chain; intermediate `pathlen:0`; leaf SAN `api.example.test`, `*.wild.example.test` |
| `rsa-root`, `rsa-leaf` | RSA-2048 root, sha256WithRSAEncryption leaf |
| `pss-leaf` | leaf signed RSASSA-PSS/SHA-256/MGF1-SHA-256, salt 32 |
| `ed-root`, `ed-leaf` | Ed25519 chain |
| `other-root`, `other-leaf` | chain to a root outside the store |
| `nonca`, `nonca-leaf` | intermediate with `CA:false` |
| `pl-inter`, `pl-sub`, `pl-leaf` | `pathlen:0` intermediate with a CA below it |
| `exp-inter`, `exp-leaf` | intermediate valid 2026..2027 only, leaf to 2036 |
| `eku-leaf` / `ku-leaf` | leaf EKU clientAuth only / KU without digitalSignature |
| `cn-leaf` | CN identity, no SAN |
| `crit-leaf` | unknown critical extension 1.2.3.4 |
| `ca-leaf` | leaf with `CA:true` |
| `wild-leaf` | SAN `*.example.test` |
| `pwild-leaf` | partial wildcards `a*.example.test`, `foo.*.example.test` |
| `ip-leaf` | SAN IP 192.0.2.41, 2001:db8::1, DNS api.example.test |
| `manysan-leaf` / `manyext-leaf` | 65 SAN entries / 33 extensions (over limits) |
| `noku-inter`, `noku-leaf` | CA keyUsage without keyCertSign |
| `eku-inter`, `ekuca-leaf` | CA extKeyUsage clientAuth only |
| `d1`..`d7`, `deep-leaf` | root + 7 intermediates + leaf = 9-cert path |
| `loop-a`, `loop-b2`, `loop-leaf` | cross-signed A↔B loop, no root |
| `p384-root`, `p384-inter`, `p384-leaf` | EC P-384 chain, ecdsa-with-SHA384 at every link; intermediate `pathlen:0` |
| `p384ca-p256leaf` | P-256 leaf under `p384-inter`, signed SHA-384 |
| `p384ca-leaf-sha256` | P-384 leaf under `p384-inter`, signed SHA-256 |
| `p256ca-root`, `p256ca-inter`, `p256ca-leaf-sha384` | P-384 leaf under a P-256 intermediate, signed SHA-384 |
