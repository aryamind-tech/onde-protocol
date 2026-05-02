# Onde Protocol

The cryptographic event engine. Defines what a valid Onde event IS.

## Status

v1 launch. Apache 2.0 licensed.

## Standalone operation

This module works alone. Build and run tests with no other Onde
module present:

```
mvn clean verify
```

The module is a pure library. Other Onde modules depend on it; it
depends on nothing in the Onde ecosystem.

## What this module does

Onde Protocol is the protocol foundation of the Onde modular
ecosystem. It defines:

- The canonical event format (`OndeEvent`, `EventHash`)
- Hash construction rules (`HashComputer` — the canonical preimage
  layout that producers and verifiers agree on, byte-for-byte)
- Producer-key fingerprint construction (`KeyFingerprint`)
- Codec for canonical serialization (`OndeEventCodec`)
- Schema definitions and validation (`SchemaEventCodec`,
  `SchemaEvolutionValidator`)
- Lifecycle event types (`LifecycleProducerId`, the
  `lifecycle_event.proto` schema)
- Compound-event composition rules (`CompoundEventCodec`)
- Semantic tag types (`OndeTag`, `TagName`, `TagEventCodec`)
- Key-compromise event types (`KeyCompromiseDeclaration`,
  `KeyCompromiseEventCodec`)
- Hybrid logical clock (`HybridLogicalClock`)
- Producer-side value types (`WriteResult`, `FsyncMode`,
  `ReplicationException`)

## What this module does NOT do

- Verify events (use Onde Verify, separate Apache 2.0 module)
- Store events (use Onde Store, commercial)
- Generate events from external sources (use Onde Witness, commercial)
- Cross-org exchange (use Onde Connect, commercial)
- Execute contracts (use Onde Contracts, commercial)
- Manage keys (key storage is operational concern, in Onde Store)

## Why this is open source

The protocol must be open for the ecosystem to work:

- SDKs in any language can implement it
- Auditors can implement third-party verifiers
- Customers can verify events without depending on commercial Onde
  modules
- Ecosystem can grow beyond what the Onde team builds directly

## Usage

Maven coordinates:

```xml
<dependency>
    <groupId>io.onde</groupId>
    <artifactId>onde-protocol</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

## Module relationships

Per spec v2.3 §"Onde Modular Architecture":

- **onde-protocol (this repo, Apache 2.0)** — protocol/event engine
- onde-verify (Apache 2.0) — verifies `.owp` against this protocol
- onde-sdk-java/python/go (Apache 2.0) — SDK implementations
- onde-store (BUSL) — commercial server enforcing strong guarantees
- onde-witness (BUSL) — commercial proof generation from external
  systems
- onde-connect (BUSL) — commercial cross-org protocol
- onde-contracts (BUSL) — commercial verifiable execution

## Build

```
mvn clean verify
```

Requires JDK 21 and Maven 3.9+. `protoc` is downloaded by the
`protoc-jar-maven-plugin`; you do not need a system install.

## License

Apache 2.0 — see [LICENSE.txt](LICENSE.txt).
