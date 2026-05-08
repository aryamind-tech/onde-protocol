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
package io.onde.protocol.event;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Immutable, value-typed wrapper around a 32-byte SHA-256 digest. Used for event identity (the
 * SHA-256 of an event's preimage) and as the linkage between an event and its predecessor
 * (parent_hash) — see invariants I2 and I5 in T2 (Formal System Model).
 *
 * <p>Two {@code EventHash} instances are equal iff their byte content is equal; {@link #hashCode()}
 * is computed from that content. Defensive copies are taken on construction and on {@link
 * #toByteArray()} so callers cannot mutate the underlying state.
 */
public final class EventHash {

    /** Length in bytes of a SHA-256 digest. */
    public static final int LENGTH = 32;

    /**
     * The all-zero hash, used as the {@code parent_hash} of the genesis event of any chain. This
     * sentinel is never the SHA-256 of any real preimage with overwhelming probability (2^-256).
     */
    public static final EventHash GENESIS = new EventHash(new byte[LENGTH]);

    private static final HexFormat HEX = HexFormat.of();

    private final byte[] bytes;

    public EventHash(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length != LENGTH) {
            throw new IllegalArgumentException(
                    "EventHash must be " + LENGTH + " bytes, got " + bytes.length);
        }
        this.bytes = bytes.clone();
    }

    /** Parse a 64-character lowercase or uppercase hex string. */
    public static EventHash fromHex(String hex) {
        Objects.requireNonNull(hex, "hex");
        if (hex.length() != LENGTH * 2) {
            throw new IllegalArgumentException(
                    "EventHash hex must be " + (LENGTH * 2) + " chars, got " + hex.length());
        }
        return new EventHash(HEX.parseHex(hex));
    }

    /** Defensive copy — the returned array is owned by the caller. */
    public byte[] toByteArray() {
        return bytes.clone();
    }

    /**
     * Feeds this hash's 32 bytes into {@code digest}. Avoids the defensive copy of {@link
     * #toByteArray()} — useful when chaining many hashes into a SHA-256 preimage (the hot path in
     * {@code HashComputer}).
     */
    public void updateDigest(java.security.MessageDigest digest) {
        digest.update(bytes);
    }

    /** 64-character lowercase hex representation. */
    public String toHex() {
        return HEX.formatHex(bytes);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof EventHash other && Arrays.equals(this.bytes, other.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return toHex();
    }
}
