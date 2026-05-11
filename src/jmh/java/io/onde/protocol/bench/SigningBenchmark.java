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

import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Random;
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
 * JMH microbenchmark for ECDSA P-256 (secp256r1) signing.
 *
 * <p>Measures the per-event signing throughput on a fixed payload size. ECDSA signing is the single
 * dominant CPU cost in the Onde producer write path — every event publication requires one
 * signature.
 *
 * <p>Run via {@code mvn -P jmh test} (see BENCHMARKS.md for full instructions). Results are written
 * to {@code target/jmh-result.json} for consumption by reporting/regression tooling.
 */
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@State(Scope.Benchmark)
@Fork(value = 1, jvmArgsAppend = {"-XX:+UseG1GC", "-Xms512m", "-Xmx512m"})
@Warmup(iterations = 3, time = 2)
@Measurement(iterations = 5, time = 5)
public class SigningBenchmark {

    /** Payload size in bytes. 1 KB matches the reference event size in performance docs. */
    @Param({"256", "1024", "4096"})
    public int payloadSize;

    private byte[] payload;
    private PrivateKey signingKey;
    private Signature signature;

    @Setup
    public void setup() throws Exception {
        payload = new byte[payloadSize];
        new Random(42).nextBytes(payload);

        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        signingKey = gen.generateKeyPair().getPrivate();

        signature = Signature.getInstance("SHA256withECDSA");
    }

    @Benchmark
    public byte[] signEvent() throws Exception {
        signature.initSign(signingKey);
        signature.update(payload);
        return signature.sign();
    }
}
