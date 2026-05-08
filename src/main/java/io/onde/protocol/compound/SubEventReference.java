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
package io.onde.protocol.compound;

import io.onde.protocol.event.EventHash;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Causal reference to a single sub-event inside a compound (T22 §22.3, prompt 03.05). The spec's
 * textual form is {@code <compound_hash_hex>#<sub_index>} — e.g. {@code "a3f9c2d...#1"} means
 * "sub-event at index 1 of compound a3f9c2d…".
 *
 * <p>The chain layer stores predecessors as 32-byte {@link EventHash} values inside the {@code
 * intended_after} list. To make a sub-event reference fit the existing chain primitives without
 * changing OndeEvent's shape, this class exposes a deterministic 32-byte synthesis:
 *
 * <pre>{@code
 * subEventHash(compoundHash, subIndex) = SHA-256(compoundHash || ":" || big-endian uint32(subIndex))
 * }</pre>
 *
 * <p>The {@code ":"} separator is the same domain-separation trick the codec uses for sub-event
 * leaves; it ensures the synthesised hash cannot collide with a regular chain hash for any compound
 * + index combination. Callers wanting to declare causal dependence on a sub-event pass the
 * synthetic hash through {@code intendedAfter(...)} on their producer write.
 *
 * <p>Reverse lookup: a consumer that has seen compound {@code C} can probe whether a given
 * predecessor hash {@code P} on an incoming event references one of {@code C}'s sub-events by
 * computing {@link #subEventHash(EventHash, int)} for each sub-index of {@code C} and comparing.
 * Cheap because the hash is deterministic and the sub-event count is bounded.
 */
public record SubEventReference(EventHash compoundHash, int subIndex) {

    /** Separator byte used in the synthetic-hash preimage. */
    private static final byte[] SEPARATOR = {':'};

    /** Spec textual format: {@code <hex>#<int>}. Zero-indexed; non-negative. */
    private static final Pattern TEXT = Pattern.compile("^([0-9a-fA-F]{64})#(\\d+)$");

    /**
     * Validates {@code subIndex >= 0} only (week-3 audit fix, finding 2.2). The upper bound —
     * {@code subIndex < compound.size()} — cannot be validated at this layer because the compound
     * payload is not in scope. Producer-side validation is the SDK's responsibility: the SDK
     * builder ({@code CompoundWriteBuilder}) knows the compound's sub-event count at construction
     * time and is the natural place to enforce the upper bound before write.
     *
     * <p>If a {@code SubEventReference} is created with an out-of-range {@code subIndex} and placed
     * in {@code intendedAfter}, the consumer's reorder buffer will silently TTL-timeout waiting for
     * the non-existent sub-event. The failure is detectable via the {@code
     * onde.consumer.reorder_buffer.timeouts} metric but not at construction time here.
     */
    public SubEventReference {
        Objects.requireNonNull(compoundHash, "compoundHash");
        if (subIndex < 0) {
            throw new IllegalArgumentException("subIndex must be non-negative: " + subIndex);
        }
    }

    /**
     * Synthetic 32-byte hash that encodes {@code (compoundHash, subIndex)}. Place this in an
     * event's {@code intendedAfter} list to declare causal dependence on the given sub-event.
     */
    public EventHash toEventHash() {
        return new EventHash(subEventHash(compoundHash, subIndex));
    }

    /** Spec textual form: {@code <hex>#<index>}. Lower-case hex. */
    public String toText() {
        return compoundHash.toHex() + "#" + subIndex;
    }

    /** Parse the {@code <hex>#<index>} textual form. Returns empty on malformed input. */
    public static Optional<SubEventReference> parse(String text) {
        if (text == null) {
            return Optional.empty();
        }
        Matcher m = TEXT.matcher(text);
        if (!m.matches()) {
            return Optional.empty();
        }
        EventHash hash = EventHash.fromHex(m.group(1));
        int idx = Integer.parseInt(m.group(2));
        return Optional.of(new SubEventReference(hash, idx));
    }

    /** Static helper — same SHA-256 formula as {@link #toEventHash()} but raw bytes. */
    public static byte[] subEventHash(EventHash compoundHash, int subIndex) {
        Objects.requireNonNull(compoundHash, "compoundHash");
        if (subIndex < 0) {
            throw new IllegalArgumentException("subIndex must be non-negative: " + subIndex);
        }
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        md.update(compoundHash.toByteArray());
        md.update(SEPARATOR);
        ByteBuffer buf = ByteBuffer.allocate(Integer.BYTES);
        buf.putInt(subIndex);
        md.update(buf.array());
        return md.digest();
    }
}
