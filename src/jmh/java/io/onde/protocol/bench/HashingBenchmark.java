/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.onde.protocol.bench;

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.event.EventHash;
import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

/**
 * JMH microbenchmark for the SHA-256 chain hash computation (canonical preimage layout from
 * {@link HashComputer}).
 *
 * <p>This is the per-event identity computation: every Onde event has its {@link EventHash}
 * derived from {@code SHA-256(canonical preimage)}. The preimage layout is fixed at
 * {@code 112 + N*32 + payload} bytes (see {@link HashComputer} javadoc).
 *
 * <p>Run via {@code mvn -P jmh test}. See BENCHMARKS.md.
 */
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@State(Scope.Benchmark)
@Fork(value = 1, jvmArgsAppend = {"-XX:+UseG1GC", "-Xms512m", "-Xmx512m"})
@Warmup(iterations = 3, time = 2)
@Measurement(iterations = 5, time = 5)
public class HashingBenchmark {

    @Param({"256", "1024", "4096"})
    public int payloadSize;

    private EventHash parentHash;
    private byte[] schemaHash;
    private byte[] producerKeyFingerprint;
    private byte[] payload;

    @Setup
    public void setup() {
        SecureRandom rng = new SecureRandom(new byte[] {42});

        byte[] parentBytes = new byte[EventHash.LENGTH];
        rng.nextBytes(parentBytes);
        parentHash = new EventHash(parentBytes);

        schemaHash = new byte[EventHash.LENGTH];
        rng.nextBytes(schemaHash);

        producerKeyFingerprint = new byte[HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH];
        rng.nextBytes(producerKeyFingerprint);

        payload = new byte[payloadSize];
        rng.nextBytes(payload);
    }

    @Benchmark
    public EventHash chainHash() {
        return HashComputer.computeHash(
                parentHash,
                /* hlc */ 1234567890L,
                schemaHash,
                producerKeyFingerprint,
                payload,
                List.of());
    }
}
