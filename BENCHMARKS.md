# Onde Protocol — Microbenchmarks (JMH)

Microbenchmarks live under `src/jmh/java/io/onde/protocol/bench/` and are
wired into the build through the `jmh` Maven profile. Default
(`mvn install`, CI verify) does not compile or run them.

This document is for **operators**. Numbers in `onde/docs/performance.md`
are pending a real run on reference hardware — contributors should treat
the benchmarks as regression detectors first, absolute-number sources
second.

## Quick start

```bash
# Compile bench sources only — fast sanity check that they still build
mvn -P jmh -DskipTests compile

# Full run with JSON output (default location: target/jmh-result.json)
mvn -P jmh -DskipTests test-compile exec:java

# Run a single benchmark class
mvn -P jmh -DskipTests test-compile exec:java \
  -Dexec.args="io.onde.protocol.bench.SigningBenchmark -rf json -rff target/sign.json"

# Reduced iterations for a quick smoke (NOT publishable numbers)
mvn -P jmh -DskipTests test-compile exec:java \
  -Dexec.args="-wi 1 -i 1 -f 1 -r 1s -w 1s -rf json -rff target/smoke.json"
```

JMH respects standard CLI flags (`-wi` warmup iterations, `-i`
measurement iterations, `-f` forks, `-tu` time unit). See
[JMH options](https://github.com/openjdk/jmh) for the full list.

## What's measured

| Class                     | Operation                              | Parameters                |
|---------------------------|----------------------------------------|---------------------------|
| `SigningBenchmark`        | ECDSA P-256 sign                        | payloadSize: 256/1024/4096|
| `VerificationBenchmark`   | ECDSA P-256 verify                      | payloadSize: 256/1024/4096|
| `HashingBenchmark`        | SHA-256 of canonical event preimage     | payloadSize: 256/1024/4096|
| `MerkleBenchmark`         | tree build, proof gen, proof verify     | leafCount: 1k/10k/100k    |

`MerkleBenchmark` deliberately re-implements the Merkle math instead of
depending on `onde-verify`. `onde-protocol` is the lowest module in the
stack and must stay free of cross-module deps; the bench mirrors
`OWP_SPECIFICATION §5.2` (duplicate-last for odd-width levels) so its
numbers are representative.

## Hardware / JVM expectations

- JDK 21 (matches `maven.compiler.release`)
- Tune off thermal throttling — pin the JVM to specific cores when
  publishing numbers (`taskset -c 0,1` on Linux; equivalent on macOS).
- Disable CPU frequency scaling (`cpupower frequency-set -g performance`).
- Quiet machine: no other heavy processes, no IDE indexing.
- Server-class CPU recommended for publishable runs; laptops are fine
  for regression detection but their numbers should not be quoted.

The default `@Fork` setting is 1 — fine for regression detection, but
publishable numbers should bump that to `-f 3` (three independent forks)
to filter JIT noise.

## Output format

JMH emits one of `text | csv | scsv | json | latex`. The Onde tooling
expects JSON via `-rf json -rff <path>`. Each benchmark entry contains:

```json
{
  "benchmark": "io.onde.protocol.bench.SigningBenchmark.signEvent",
  "mode": "thrpt",
  "threads": 1,
  "forks": 1,
  "params": { "payloadSize": "1024" },
  "primaryMetric": {
    "score": 12345.67,
    "scoreError": 12.3,
    "scoreUnit": "ops/ms",
    "rawData": [[ ... ]]
  }
}
```

For the cross-component reporting envelope the Onde toolchain wraps
per-benchmark JMH output with the schema below
([`benchmarks/schema.json`](../onde-store/benchmarks/schema.json)). The
envelope is what the regression workflow compares against the baseline.

## Reporting envelope

Every benchmark — JMH micro, component, or end-to-end — emits a single
JSON document conforming to:

```json
{
  "$schema": "https://onde.io/benchmarks/schema/v1",
  "version": "1",
  "timestamp": "2026-05-04T10:00:00Z",
  "git_commit": "abc123...",
  "benchmark": "store-write-throughput",
  "category": "component",
  "environment": {
    "cpu_model": "Intel(R) Xeon(R) Platinum 8375C @ 2.90GHz",
    "cpu_count": 8,
    "memory_gb": 32,
    "os": "Linux 5.15.0-1041-aws",
    "jvm": "OpenJDK 21.0.4+7",
    "node_count": 3,
    "instance_type": "c5.xlarge"
  },
  "config": {
    "duration_seconds": 300,
    "payload_size_bytes": 1024,
    "concurrency": 10
  },
  "results": {
    "writes_per_second": 5234,
    "p50_latency_ms": 12.0,
    "p95_latency_ms": 31.0,
    "p99_latency_ms": 47.0,
    "replication_lag_max_events": 23,
    "errors": 0
  },
  "raw_artifacts": [
    "results/2026-05-04/store-write-throughput-jmh.json"
  ]
}
```

`category` is one of `microbench` | `component` | `e2e`. The full schema
(JSON Schema draft-07) is at
[`onde-store/benchmarks/schema.json`](../onde-store/benchmarks/schema.json).

## Regression workflow

`.github/workflows/perf-regression.yml` runs the JMH suite on PRs that
touch `src/main/java/**` or `src/jmh/java/**` and compares against a
baseline JSON committed at `benchmarks/baseline/microbench.json`. The
comparator (`scripts/perf-compare.sh`) fails the build when any
benchmark regresses by more than 20%.

The baseline file is intentionally **absent** at first — populate it
from the first publishable run with:

```bash
mkdir -p benchmarks/baseline
cp target/jmh-result.json benchmarks/baseline/microbench.json
git add benchmarks/baseline/microbench.json
git commit -m "chore: capture initial JMH baseline"
```

Until then, the workflow exits 0 with a "no baseline; skipping
comparison" notice.
