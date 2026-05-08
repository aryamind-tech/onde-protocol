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
package io.onde.protocol.time;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class HybridLogicalClockTest {

    @Test
    void consecutiveNowCallsAreStrictlyIncreasing() {
        HybridLogicalClock clock = new HybridLogicalClock();
        long previous = -1L;
        for (int i = 0; i < 10_000; i++) {
            long hlc = clock.now();
            assertTrue(hlc > previous, "HLC went backward at iteration " + i);
            previous = hlc;
        }
    }

    @Test
    void hundredThousandCallsInSameMillisecondAreUnique() {
        // Pin the wall clock — every call sees the same physical millis.
        // The logical counter increments and rolls into the next physical
        // millis on overflow, but no two HLCs are equal.
        long fixedWall = 1_700_000_000_000L;
        HybridLogicalClock clock = new HybridLogicalClock(0L, () -> fixedWall);
        Set<Long> seen = new HashSet<>(100_000);
        long previous = -1L;
        for (int i = 0; i < 100_000; i++) {
            long hlc = clock.now();
            assertTrue(seen.add(hlc), "duplicate HLC at iteration " + i + ": " + hlc);
            assertTrue(hlc > previous, "HLC went backward at iteration " + i);
            previous = hlc;
        }
        assertEquals(100_000, seen.size());
    }

    @Test
    void updateAdvancesPastFutureReceivedHlc() {
        HybridLogicalClock clock = new HybridLogicalClock();
        // 10 seconds in the future relative to wall clock.
        long futureWall = System.currentTimeMillis() + 10_000L;
        long futureHlc = HybridLogicalClock.encode(futureWall, 5);
        clock.update(futureHlc);
        long next = clock.now();
        assertTrue(
                next > futureHlc,
                () ->
                        "expected next HLC > received future HLC; received="
                                + HybridLogicalClock.toIso8601(futureHlc)
                                + " next="
                                + HybridLogicalClock.toIso8601(next));
        long[] parts = HybridLogicalClock.decode(next);
        assertTrue(parts[0] >= futureWall);
    }

    @Test
    void updateRespectsLocalAndWallClockMaxima() {
        AtomicLong wall = new AtomicLong(2_000L);
        HybridLogicalClock clock = new HybridLogicalClock(0L, wall::get);
        // Local advances first.
        long local = clock.now();
        assertEquals(2_000L, HybridLogicalClock.decode(local)[0]);

        // Receive a smaller HLC — local must stay larger.
        clock.update(HybridLogicalClock.encode(1_000L, 7));
        long after = clock.now();
        assertTrue(after > local);
        assertEquals(2_000L, HybridLogicalClock.decode(after)[0]);

        // Wall jumps; local should follow.
        wall.set(5_000L);
        long jumped = clock.now();
        assertEquals(5_000L, HybridLogicalClock.decode(jumped)[0]);
        assertEquals(0L, HybridLogicalClock.decode(jumped)[1]);
    }

    @Test
    void encodeDecodeRoundTripForEdgeMillis() {
        long[] millis = {
            0L,
            1L,
            (long) Integer.MAX_VALUE, // year 2038 boundary as seconds — this is millis
            2_147_483_647_000L, // 2038 in millis
            4_102_444_800_000L, // 2100-01-01T00:00:00Z
            HybridLogicalClock.MAX_PHYSICAL_MILLIS
        };
        int[] logicals = {0, 1, 42, HybridLogicalClock.MAX_LOGICAL};
        for (long m : millis) {
            for (int l : logicals) {
                long encoded = HybridLogicalClock.encode(m, l);
                long[] decoded = HybridLogicalClock.decode(encoded);
                assertEquals(m, decoded[0], "millis mismatch at (" + m + "," + l + ")");
                assertEquals(l, decoded[1], "logical mismatch at (" + m + "," + l + ")");
            }
        }
    }

    @Test
    void encodeRejectsOutOfRange() {
        assertThrows(IllegalArgumentException.class, () -> HybridLogicalClock.encode(-1L, 0));
        assertThrows(
                IllegalArgumentException.class,
                () -> HybridLogicalClock.encode(HybridLogicalClock.MAX_PHYSICAL_MILLIS + 1, 0));
        assertThrows(IllegalArgumentException.class, () -> HybridLogicalClock.encode(0L, -1));
        assertThrows(
                IllegalArgumentException.class,
                () -> HybridLogicalClock.encode(0L, HybridLogicalClock.MAX_LOGICAL + 1));
    }

    @Test
    void toIso8601FormatsLikeIsoInstantWithCounterSuffix() {
        // 2026-04-17T10:00:00.123Z, logical 0 — no suffix.
        long millis = Instant.parse("2026-04-17T10:00:00.123Z").toEpochMilli();
        long hlc = HybridLogicalClock.encode(millis, 0);
        assertEquals("2026-04-17T10:00:00.123Z", HybridLogicalClock.toIso8601(hlc));

        long withCounter = HybridLogicalClock.encode(millis, 42);
        assertEquals("2026-04-17T10:00:00.123Z[42]", HybridLogicalClock.toIso8601(withCounter));
    }

    @Test
    void recoveryConstructorPreservesMonotonicity() {
        long stored = HybridLogicalClock.encode(System.currentTimeMillis() + 1_000_000L, 99);
        HybridLogicalClock clock = new HybridLogicalClock(stored);
        long next = clock.now();
        assertTrue(
                next > stored,
                () -> "expected next > stored after recovery; stored=" + stored + " next=" + next);
    }

    @Test
    void concurrentNowProducesUniqueValuesAcrossThreads() throws Exception {
        int threads = 10;
        int perThread = 5_000;
        HybridLogicalClock clock = new HybridLogicalClock();
        ConcurrentHashMap<Long, Integer> seen = new ConcurrentHashMap<>(threads * perThread);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        AtomicLong duplicates = new AtomicLong();
        for (int t = 0; t < threads; t++) {
            final int tid = t;
            pool.submit(
                    () -> {
                        try {
                            start.await();
                            for (int i = 0; i < perThread; i++) {
                                long hlc = clock.now();
                                Integer prev = seen.putIfAbsent(hlc, tid);
                                if (prev != null) {
                                    duplicates.incrementAndGet();
                                }
                            }
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        } finally {
                            done.countDown();
                        }
                    });
        }
        start.countDown();
        assertTrue(done.await(30, TimeUnit.SECONDS));
        pool.shutdown();
        assertEquals(
                0,
                duplicates.get(),
                () ->
                        duplicates.get()
                                + " duplicate HLCs across "
                                + threads
                                + " threads x "
                                + perThread
                                + " calls");
        assertEquals(threads * perThread, seen.size());
    }

    @Test
    void currentReadsWithoutAdvancing() {
        HybridLogicalClock clock = new HybridLogicalClock();
        long first = clock.now();
        long peek = clock.current();
        assertEquals(first, peek);
        long second = clock.now();
        assertTrue(second > peek);
        assertEquals(second, clock.current());
    }

    @Test
    void clockSkewGaugeTracksPhysicalDelta() {
        // Pin wall to 1000ms; the HLC's physical component will match initially, then we
        // burn the logical counter through 65 536 calls forcing the physical to roll forward
        // by one ms. After that, lastClockSkewNanos should report (1001 - 1000) * 1e6 = 1e6 ns.
        AtomicLong wall = new AtomicLong(1_000L);
        HybridLogicalClock clock = new HybridLogicalClock(0L, wall::get);
        clock.now();
        // Physical == wall here, so skew is 0.
        assertEquals(0L, clock.lastClockSkewNanos());

        // Drive the logical counter to overflow — 65 536 more calls all in the same wall
        // millisecond. The physical component will tick to 1001 mid-burst.
        for (int i = 0; i < HybridLogicalClock.MAX_LOGICAL + 1; i++) {
            clock.now();
        }
        // After overflow the HLC physical is at least 1001; wall is still 1000; skew >= 1ms.
        assertTrue(
                clock.lastClockSkewNanos() >= 1_000_000L,
                () -> "expected skew >= 1ms; got " + clock.lastClockSkewNanos() + "ns");
    }

    @Test
    void backwardJumpCounterIncrements() {
        // Step the wall forward, then back, then back again, then forward — only the two
        // backward steps should each add one to the counter. Re-reads of the same wall don't
        // re-trigger.
        AtomicLong wall = new AtomicLong(2_000L);
        HybridLogicalClock clock = new HybridLogicalClock(0L, wall::get);
        clock.now();
        assertEquals(0L, clock.backwardJumpCount());

        wall.set(3_000L); // forward — no jump
        clock.now();
        assertEquals(0L, clock.backwardJumpCount());

        wall.set(2_500L); // backward — +1
        clock.now();
        assertEquals(1L, clock.backwardJumpCount());

        wall.set(2_500L); // same — no re-trigger
        clock.now();
        assertEquals(1L, clock.backwardJumpCount());

        wall.set(2_000L); // backward again — +1
        clock.now();
        assertEquals(2L, clock.backwardJumpCount());

        wall.set(4_000L); // forward — no jump
        clock.now();
        assertEquals(2L, clock.backwardJumpCount());
    }
}
