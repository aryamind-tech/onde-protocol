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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

/**
 * JMH microbenchmark for Merkle tree operations: full-tree construction, inclusion proof
 * generation, and inclusion proof verification.
 *
 * <p>Tree construction is parameterised over 1k / 10k / 100k leaves to characterise scaling.
 * Construction is O(N) in leaves; proof generation and verification are O(log2 N).
 *
 * <p>The hashing rule mirrors {@code OWP_SPECIFICATION §5.2} duplicate-last for odd-width levels —
 * intentionally self-contained here so {@code onde-protocol} stays free of a dependency on
 * {@code onde-verify}'s {@code MerkleTree} for the bench module.
 *
 * <p>Run via {@code mvn -P jmh test}. See BENCHMARKS.md.
 */
@BenchmarkMode({Mode.AverageTime, Mode.Throughput})
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@State(Scope.Benchmark)
@Fork(value = 1, jvmArgsAppend = {"-XX:+UseG1GC", "-Xms1g", "-Xmx2g"})
@Warmup(iterations = 2, time = 2)
@Measurement(iterations = 3, time = 5)
public class MerkleBenchmark {

    @Param({"1000", "10000", "100000"})
    public int leafCount;

    private List<byte[]> leaves;
    private byte[] precomputedRoot;
    private List<byte[]> precomputedProof;
    private byte[] precomputedLeaf;
    private long precomputedLeafIndex;

    @Setup(Level.Trial)
    public void setup() {
        SecureRandom rng = new SecureRandom(new byte[] {42});
        leaves = new ArrayList<>(leafCount);
        for (int i = 0; i < leafCount; i++) {
            byte[] h = new byte[32];
            rng.nextBytes(h);
            leaves.add(h);
        }

        // Precompute artefacts so proof-gen / proof-verify benchmarks don't pay
        // the O(N) build cost on every iteration.
        List<List<byte[]>> levels = buildAllLevels(leaves);
        precomputedRoot = levels.get(levels.size() - 1).get(0);
        precomputedLeafIndex = leafCount / 2L;
        precomputedLeaf = leaves.get((int) precomputedLeafIndex);
        precomputedProof = inclusionPath(levels, precomputedLeafIndex);
    }

    @Benchmark
    public byte[] buildTree() {
        List<List<byte[]>> levels = buildAllLevels(leaves);
        return levels.get(levels.size() - 1).get(0);
    }

    @Benchmark
    public List<byte[]> generateInclusionProof() {
        // Re-build then extract the path. This costs O(N) build + O(log N) walk —
        // separates "compute proof from scratch" from the cached-tree case below.
        List<List<byte[]>> levels = buildAllLevels(leaves);
        return inclusionPath(levels, precomputedLeafIndex);
    }

    @Benchmark
    public boolean verifyInclusionProof() {
        return verifyInclusion(
                precomputedLeaf, precomputedLeafIndex, leafCount, precomputedProof, precomputedRoot);
    }

    // ----- helpers (self-contained Merkle math, mirrors OWP_SPECIFICATION §5.2) -----

    private static List<List<byte[]>> buildAllLevels(List<byte[]> leafHashes) {
        MessageDigest digest = newSha256();
        List<List<byte[]>> levels = new ArrayList<>();
        List<byte[]> level = new ArrayList<>(leafHashes.size());
        for (byte[] leaf : leafHashes) {
            level.add(leaf);
        }
        levels.add(level);
        while (level.size() > 1) {
            List<byte[]> next = new ArrayList<>((level.size() + 1) / 2);
            for (int i = 0; i < level.size(); i += 2) {
                byte[] left = level.get(i);
                byte[] right = (i + 1 < level.size()) ? level.get(i + 1) : level.get(i);
                digest.reset();
                digest.update(left);
                digest.update(right);
                next.add(digest.digest());
            }
            levels.add(next);
            level = next;
        }
        return levels;
    }

    private static List<byte[]> inclusionPath(List<List<byte[]>> levels, long leafIndex) {
        List<byte[]> path = new ArrayList<>();
        long currentIndex = leafIndex;
        long levelSize = levels.get(0).size();
        int level = 0;
        while (levelSize > 1) {
            long siblingIndex;
            if ((currentIndex & 1L) == 1L) {
                siblingIndex = currentIndex - 1L;
            } else if (currentIndex + 1L < levelSize) {
                siblingIndex = currentIndex + 1L;
            } else {
                // Duplicate-last rule.
                siblingIndex = currentIndex;
            }
            path.add(levels.get(level).get((int) siblingIndex));
            currentIndex >>>= 1;
            levelSize = (levelSize + 1L) / 2L;
            level++;
        }
        return path;
    }

    private static boolean verifyInclusion(
            byte[] leaf, long leafIndex, long totalLeaves, List<byte[]> path, byte[] expectedRoot) {
        MessageDigest digest = newSha256();
        byte[] running = leaf;
        long currentIndex = leafIndex;
        long levelSize = totalLeaves;
        int hop = 0;
        while (levelSize > 1) {
            byte[] sibling = path.get(hop);
            digest.reset();
            if ((currentIndex & 1L) == 1L) {
                // We are the right child.
                digest.update(sibling);
                digest.update(running);
            } else {
                // We are the left child (or the lone tail under duplicate-last).
                digest.update(running);
                digest.update(sibling);
            }
            running = digest.digest();
            currentIndex >>>= 1;
            levelSize = (levelSize + 1L) / 2L;
            hop++;
        }
        if (running.length != expectedRoot.length) {
            return false;
        }
        for (int i = 0; i < running.length; i++) {
            if (running[i] != expectedRoot[i]) {
                return false;
            }
        }
        return true;
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
