# Onde Release Signing Key

All Onde Maven Central artifacts under the `ma.aryamind.onde:*` namespace are signed with the
following GPG key. Customers, auditors, and anyone consuming the published JARs should verify
that the artifacts they download were actually signed by this key before trusting them in
production.

| Field        | Value                                                              |
|--------------|--------------------------------------------------------------------|
| Identity     | `Aryamind SARL (Onde release signing key) <releases@aryamind.ma>` |
| Key ID       | `4E31F70388F04EA8`                                                 |
| Fingerprint  | `92A0F90DEC2F81A258D257514E31F70388F04EA8`                         |
| Algorithm    | RSA 4096                                                           |
| Created      | 2026-05-07                                                         |
| Expires      | 2031-05-06                                                         |
| Available on | `keyserver.ubuntu.com`, `keys.openpgp.org`                         |

## Verifying a release artifact

```bash
# 1. Fetch the public key.
gpg --keyserver keyserver.ubuntu.com --recv-keys 4E31F70388F04EA8

# 2. Confirm the fingerprint matches the value in the table above.
gpg --fingerprint 4E31F70388F04EA8

# 3. Download the artifact and its detached signature from Maven Central.
#    e.g. for ma.aryamind.onde:onde-protocol:0.1.0:
curl -O https://repo1.maven.org/maven2/ma/aryamind/onde/onde-protocol/0.1.0/onde-protocol-0.1.0.jar
curl -O https://repo1.maven.org/maven2/ma/aryamind/onde/onde-protocol/0.1.0/onde-protocol-0.1.0.jar.asc

# 4. Verify the detached signature against the JAR.
gpg --verify onde-protocol-0.1.0.jar.asc onde-protocol-0.1.0.jar
```

A successful verification produces output containing:

```
Good signature from "Aryamind SARL (Onde release signing key) <releases@aryamind.ma>"
```

If you see a different identity, a different fingerprint, or a "BAD signature" message, the
artifact has been tampered with or replaced — do not use it. Report the incident to
`security@aryamind.ma` and re-verify by re-downloading from Maven Central directly.

## Reporting key compromise

If you suspect this key has been compromised, contact `security@aryamind.ma` immediately. We
will:

1. Publish a key revocation certificate to the public keyservers (the revocation cert is held
   offline for exactly this purpose).
2. Rotate to a new release signing key.
3. Update this document with the new key ID and fingerprint.
4. Re-sign the existing released artifacts with the new key (the original `.asc` files stay
   on Maven Central — they cannot be removed — but a `.asc.revoked` companion file or
   advisory will document the rotation).

Treat any artifact signed solely by a revoked key as untrusted from the revocation date
forward.

## Why we sign

Maven Central can technically host any artifact under any namespace once the namespace is
claimed. Signature verification is the only out-of-band check that proves an artifact was
actually built and uploaded by Aryamind. A consumer who only checks `groupId:artifactId:version`
matches what they expected has not protected themselves against namespace takeover, dependency
confusion, or post-publication tampering. Verifying the GPG signature against this published
fingerprint closes that gap.

## Key expiry

This key expires on `2031-05-06`. Aryamind will rotate to a successor key before then,
publishing the new key ID + fingerprint in this document and re-signing recent artifacts under
the new key. Cached versions of this document on the public web may go stale; the canonical
source is always the version on the `main` branch of the public `onde-protocol` GitHub
repository.
