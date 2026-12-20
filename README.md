> ⚠️ **DECOMMISSIONED 2026-05-15.** Onde was retired as a product line; its
> architectural ideas and byte-identity cross-implementation harness were
> carried forward into [CarveTrace](https://github.com/aryamind-tech/carvetrace).
> This repo is preserved read-only for git-archaeology. No new work.

# Onde Protocol

The cryptographic event format that every Onde module reads and writes — open, specified, and
implementable in any language.

## Quickstart

Add the dependency to your `pom.xml`:

```xml
<dependency>
    <groupId>ma.aryamind.onde</groupId>
    <artifactId>onde-protocol</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

Build a canonical event preimage and compute its hash:

```java
import ma.aryamind.onde.protocol.chain.HashComputer;
import ma.aryamind.onde.protocol.event.EventHash;

byte[] preimage = HashComputer.preimage(parentHash, hlc, schemaHash, fingerprint, payload, intendedAfter);
EventHash hash = HashComputer.computeHash(parentHash, hlc, schemaHash, fingerprint, payload, intendedAfter);
```

> **Until Maven Central publishes 0.1.0** (gated on the validation gate per
> [`STRATEGY_DECISIONS.md`](https://github.com/aryamind-tech/onde/blob/main/STRATEGY_DECISIONS.md)),
> the `0.1.0-SNAPSHOT` artifact is built locally with `mvn install` from this repository. The
> `0.1.0` released artifact will resolve from Maven Central directly once it lands.

## What this is

Onde Protocol is the cryptographic foundation of the Onde modular ecosystem. It defines, byte
for byte, what a valid Onde event looks like — so producers, consumers, verifiers, and
storage layers in any implementation language can interoperate safely.

The artifact ships:

- **Canonical event format** — `OndeEvent`, `EventHash`
- **Hash construction** — `HashComputer.preimage(...)` + `computeHash(...)`, the canonical
  preimage layout that every producer and verifier agrees on
- **Producer-key fingerprint** — `KeyFingerprint.fingerprint(PublicKey)` (SHA-256 of DER
  SubjectPublicKeyInfo)
- **Canonical serialisation** — `OndeEventCodec` (wire format on chain)
- **Compound-event composition** — `CompoundEventCodec`, `SubEventReference`
- **Schema, tag, lifecycle, and key-compromise event types** — the full proto-backed event
  taxonomy needed to express the protocol
- **Hybrid logical clock** — `HybridLogicalClock` for causal time
- **Producer-side value types** — `WriteResult`, `FsyncMode`, `ReplicationException`

## What this is *not*

- An event verifier — see
  [`onde-verify`](https://github.com/aryamind-tech/onde-verify), the standalone Apache 2.0
  verification library + CLI
- An event signer — see
  [`onde-sdk-java-core`](https://github.com/aryamind-tech/onde-sdk-java) (`io.onde.sdk.EventSigner`)
- A storage server — see Onde Store (proprietary commercial)
- A proof generator from external systems — see Onde Witness (proprietary commercial)

## Status

- **Version**: `0.1.0-SNAPSHOT` (publishes as `0.1.0` on Maven Central after the validation
  gate completes; see [`STRATEGY_DECISIONS.md`](https://github.com/aryamind-tech/onde/blob/main/STRATEGY_DECISIONS.md))
- **License**: Apache 2.0 — see [LICENSE.txt](LICENSE.txt)
- **Coordinates**: `ma.aryamind.onde:onde-protocol:0.1.0-SNAPSHOT`
- **Java**: 21 minimum
- **Dependencies**: protobuf-java, BouncyCastle (key-fingerprint EC encoding); zero Onde
  dependencies — pure library

## Why this is open

The protocol must be open for the ecosystem to work:

- SDKs in any language can implement it without needing a commercial agreement
- Auditors can build third-party verifiers
- Customers can verify events forever without depending on Aryamind remaining operational
- The "verify independently" pitch of the broader Onde product depends on the protocol being
  inspectable

The full strategy reasoning is in
[`STRATEGY_DECISIONS.md`](https://github.com/aryamind-tech/onde/blob/main/STRATEGY_DECISIONS.md).

## Documentation

- [`docs/release-gpg-key.md`](docs/release-gpg-key.md) — public fingerprint of the GPG key
  signing every Maven Central artefact, plus the `gpg --verify` workflow customers use to
  authenticate downloads
- The [Onde meta-repo](https://github.com/aryamind-tech/onde) hosts the technical
  specification (`docs/onde_technical_spec_v2.3.docx`) and architecture overview

## License

Apache License 2.0 — see [LICENSE.txt](LICENSE.txt). The artefact is signed with the Aryamind
release key (fingerprint published in [`docs/release-gpg-key.md`](docs/release-gpg-key.md)).

---

## For contributors

### Build

```bash
mvn clean verify
```

Requires JDK 21 and Maven 3.9+. `protoc` is downloaded by the `protoc-jar-maven-plugin`; you
do not need a system install. The build is self-contained — no other Onde module needs to be
installed locally.

### Module relationships

Per spec v2.3 §"Onde Modular Architecture":

- **`onde-protocol` (this repo, Apache 2.0)** — protocol/event engine
- `onde-verify` (Apache 2.0) — verifies `.owp` against this protocol
- `onde-sdk-java-core` (Apache 2.0) — produces signed events using this protocol
- `onde-store`, `onde-witness`, `onde-cli`, `onde-adapters` (proprietary commercial) — depend
  on `onde-protocol` + `onde-verify` for the core types

### Release

Maven Central release pipeline lives in `.github/workflows/release.yml` and lies dormant
until a `v*` tag is pushed. The first publication is `v0.1.0-RC1` after the validation gate
passes (`mvn-prompts/week9-hardening` exercises). Setup details are in
[`onde/docs/maven-central-setup.md`](https://github.com/aryamind-tech/onde/blob/main/docs/maven-central-setup.md).
