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

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * Hybrid Logical Clock — wall-clock millis paired with a 16-bit logical counter, packed into a
 * single signed {@code long}. Used as the {@code hlc} field on every {@link
 * io.onde.protocol.event.OndeEvent}.
 *
 * <p><strong>HLC is metadata, not an ordering guarantee.</strong> Per T4 ("HLC removed from
 * ordering guarantees — metadata only"), Onde's ordering comes from the SHA-256 hash chain
 * (intra-shard) and {@code intended_after} causal references (cross-shard). This clock exists so
 * events can be displayed in approximate physical-time order in dashboards and snapshots (T7 —
 * Global Snapshot, T13 — Aggregation timing). It is not consulted on the read-or-deliver path.
 *
 * <h2>Encoding</h2>
 *
 * <pre>
 *   bit 63          16 15            0
 *   +-------------------+---------------+
 *   |  physical millis  | logical count |
 *   |     (48 bits)     |   (16 bits)   |
 *   +-------------------+---------------+
 * </pre>
 *
 * <p>48 bits of milliseconds since the epoch covers the year 8925 AD; the 16-bit logical counter
 * allows up to 65 536 events per millisecond per producer before the counter rolls into the next
 * physical millisecond. Encoded HLCs are strictly monotonic: a later event always encodes to a
 * larger {@code long}.
 *
 * <h2>Concurrency</h2>
 *
 * <p>State lives in a single {@link AtomicLong} so {@link #now()} and {@link #update(long)} are
 * lock-free (compare-and-swap in a retry loop). One {@code HybridLogicalClock} instance is shared
 * across the threads of a single producer.
 *
 * <h2>Persistence</h2>
 *
 * <p>HLC state must not regress across process restarts. The expected pattern is to read the {@code
 * hlc} of the last event on disk (or the last acked event in the CAS store) and pass it to {@link
 * #HybridLogicalClock(long)}. The first {@link #now()} after construction is then guaranteed to be
 * strictly greater than the recovered value, regardless of wall-clock skew.
 */
public final class HybridLogicalClock {

    /** Number of bits reserved for the logical counter. */
    public static final int LOGICAL_BITS = 16;

    /** Maximum logical counter value (65 535). */
    public static final int MAX_LOGICAL = (1 << LOGICAL_BITS) - 1;

    /** Maximum physical millis value (covers year 8925). */
    public static final long MAX_PHYSICAL_MILLIS = (1L << (Long.SIZE - LOGICAL_BITS)) - 1;

    private static final long LOGICAL_MASK = MAX_LOGICAL;

    private final AtomicLong state;
    private final LongSupplier wallClock;

    /**
     * Most recent {@code (physical - wall) * 1_000_000} in nanoseconds, recorded at every {@link
     * #now()} / {@link #update(long)} call. Positive means the HLC is ahead of wall — usually a
     * burst of calls inside one millisecond bumping the logical counter; persistently large
     * positive values point at a wall-clock that's drifting slow. Drives the {@code
     * onde.hlc.physical_skew_nanos} gauge (prompt 02.10, Gap F).
     */
    private final AtomicLong lastClockSkewNanos = new AtomicLong();

    /**
     * Number of times the wall-clock reading went backwards relative to the previous observed wall
     * reading — i.e. NTP step-correction or VM live-migration. Drives the {@code
     * onde.hlc.backward_jump_count} counter (prompt 02.10, Gap F). Monotonic.
     */
    private final AtomicLong backwardJumpCount = new AtomicLong();

    /** Last observed wall-clock millis — used to detect backward jumps. */
    private final AtomicLong lastWallObservedMillis = new AtomicLong();

    /** Start at zero — no recovered state. The first {@link #now()} will adopt wall-clock time. */
    public HybridLogicalClock() {
        this(0L);
    }

    /**
     * Construct with recovered state — typically the {@code hlc} of the last durable event for this
     * producer. The first {@link #now()} after this is guaranteed to be {@code > initialHlc}.
     */
    public HybridLogicalClock(long initialHlc) {
        this(initialHlc, System::currentTimeMillis);
    }

    /** Test seam — allow injecting a deterministic wall clock. */
    HybridLogicalClock(long initialHlc, LongSupplier wallClock) {
        this.state = new AtomicLong(initialHlc);
        this.wallClock = wallClock;
    }

    /**
     * Pack a physical-millis / logical-counter pair into a single HLC.
     *
     * @throws IllegalArgumentException if either component is out of range
     */
    public static long encode(long physicalMillis, int logical) {
        if (physicalMillis < 0 || physicalMillis > MAX_PHYSICAL_MILLIS) {
            throw new IllegalArgumentException(
                    "physicalMillis out of range [0, "
                            + MAX_PHYSICAL_MILLIS
                            + "]: "
                            + physicalMillis);
        }
        if (logical < 0 || logical > MAX_LOGICAL) {
            throw new IllegalArgumentException(
                    "logical out of range [0, " + MAX_LOGICAL + "]: " + logical);
        }
        return (physicalMillis << LOGICAL_BITS) | (long) logical;
    }

    /**
     * Unpack an HLC into {@code [physicalMillis, logicalCounter]}. Returned as a {@code long[]} for
     * symmetry with {@link #encode(long, int)} — both values are non-negative.
     */
    public static long[] decode(long hlc) {
        long physical = (hlc >>> LOGICAL_BITS) & MAX_PHYSICAL_MILLIS;
        long logical = hlc & LOGICAL_MASK;
        return new long[] {physical, logical};
    }

    /**
     * Render an HLC as ISO-8601 with the logical counter appended in brackets, e.g. {@code
     * 2026-04-17T10:00:00.123Z[42]}. The bracket suffix is dropped when the counter is zero so the
     * common case looks like a vanilla ISO timestamp.
     */
    public static String toIso8601(long hlc) {
        long[] parts = decode(hlc);
        String iso = DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(parts[0]));
        return parts[1] == 0 ? iso : iso + "[" + parts[1] + "]";
    }

    /**
     * Generate the next HLC for a locally-originated event. Returns a value strictly greater than
     * every previous return from this clock and every {@code receivedHlc} ever passed to {@link
     * #update(long)}.
     *
     * <p>This is a strict-monotonic variant of HLC, not the literal Kulkarni 2014 algorithm: when
     * wall-clock time equals the stored physical component we still bump the logical counter
     * (Kulkarni would only bump it when wall &lt; stored). The resulting encoded {@code long} is
     * strictly increasing on consecutive calls — a useful invariant for ordering events by encoded
     * HLC alone — at the cost of being one tick "ahead" of plain Kulkarni in some cases. {@link
     * #update(long)} below is plain Kulkarni.
     *
     * <p>If the logical counter would overflow 16 bits within a single millisecond, the physical
     * component is bumped forward by one — the HLC may briefly run ahead of wall-clock time, but it
     * never regresses.
     */
    public long now() {
        while (true) {
            long wall = wallClock.getAsLong();
            long current = state.get();
            long currentPhys = current >>> LOGICAL_BITS;
            long currentLog = current & LOGICAL_MASK;

            long newPhys;
            long newLog;
            if (wall > currentPhys) {
                newPhys = wall;
                newLog = 0;
            } else {
                newPhys = currentPhys;
                newLog = currentLog + 1;
                if (newLog > MAX_LOGICAL) {
                    newPhys = currentPhys + 1;
                    newLog = 0;
                }
            }
            if (newPhys > MAX_PHYSICAL_MILLIS) {
                throw new IllegalStateException(
                        "HLC physical component would exceed " + MAX_PHYSICAL_MILLIS);
            }
            long candidate = (newPhys << LOGICAL_BITS) | newLog;
            if (state.compareAndSet(current, candidate)) {
                recordClockObservations(wall, newPhys);
                return candidate;
            }
            // Lost the race against another thread; reread state and retry.
        }
    }

    /**
     * Merge an HLC observed from another node, per the standard HLC algorithm (Kulkarni et al.,
     * "Logical Physical Clocks", OPODIS 2014). Ensures that any subsequent {@link #now()} returns a
     * value strictly greater than {@code receivedHlc} and any prior local return.
     */
    public void update(long receivedHlc) {
        long msgPhys = receivedHlc >>> LOGICAL_BITS;
        long msgLog = receivedHlc & LOGICAL_MASK;
        while (true) {
            long wall = wallClock.getAsLong();
            long current = state.get();
            long currentPhys = current >>> LOGICAL_BITS;
            long currentLog = current & LOGICAL_MASK;

            long newPhys = Math.max(Math.max(currentPhys, msgPhys), wall);
            long newLog;
            if (newPhys == currentPhys && newPhys == msgPhys) {
                newLog = Math.max(currentLog, msgLog) + 1;
            } else if (newPhys == currentPhys) {
                newLog = currentLog + 1;
            } else if (newPhys == msgPhys) {
                newLog = msgLog + 1;
            } else {
                // newPhys == wall and is strictly greater than both.
                newLog = 0;
            }
            if (newLog > MAX_LOGICAL) {
                newPhys += 1;
                newLog = 0;
            }
            if (newPhys > MAX_PHYSICAL_MILLIS) {
                throw new IllegalStateException(
                        "HLC physical component would exceed " + MAX_PHYSICAL_MILLIS);
            }
            long candidate = (newPhys << LOGICAL_BITS) | newLog;
            if (state.compareAndSet(current, candidate)) {
                recordClockObservations(wall, newPhys);
                return;
            }
        }
    }

    /**
     * Read the current packed state without advancing it. Mostly useful for persisting the clock at
     * shutdown so the next process can recover via {@link #HybridLogicalClock(long)}.
     */
    public long current() {
        return state.get();
    }

    /**
     * Most recent {@code physical - wall} delta in nanoseconds. Positive when the HLC's physical
     * component is ahead of wall-clock (e.g. mid-burst inside a millisecond, or NTP just stepped
     * the clock back). See the field doc for {@link #lastClockSkewNanos}.
     */
    public long lastClockSkewNanos() {
        return lastClockSkewNanos.get();
    }

    /**
     * Total observed wall-clock backward jumps since this clock was constructed (prompt 02.10, Gap
     * F). Monotonic; exposed for the {@code onde.hlc.backward_jump_count} counter.
     */
    public long backwardJumpCount() {
        return backwardJumpCount.get();
    }

    private void recordClockObservations(long wall, long newPhys) {
        // Skew sample: gap between HLC's physical component and the wall reading we just took.
        long skewNanos = (newPhys - wall) * 1_000_000L;
        lastClockSkewNanos.set(skewNanos);
        // Backward-jump detection: the wall reading is the latest observation of the OS clock.
        // Replace the previous reading atomically; if it dropped, count one jump. We update the
        // tracked value (rather than holding a high-water mark) so steady-state same-wall calls
        // don't re-trigger after a single NTP correction.
        while (true) {
            long prev = lastWallObservedMillis.get();
            if (lastWallObservedMillis.compareAndSet(prev, wall)) {
                if (prev != 0L && wall < prev) {
                    backwardJumpCount.incrementAndGet();
                }
                return;
            }
        }
    }
}
