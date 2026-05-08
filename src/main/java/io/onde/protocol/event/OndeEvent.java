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

import io.onde.protocol.chain.HashComputer;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Immutable event record. Every Onde event carries its own SHA-256 hash, the hash of its
 * predecessor on the same shard, an HLC timestamp, the schema identifier of its payload, the
 * 32-byte SHA-256 fingerprint of the producer's public key, the payload bytes, the producer's ECDSA
 * signature, and an optional list of causal references ({@code intended_after} — see L2 in T2.5.3
 * Consistency Hierarchy).
 *
 * <p>This class enforces invariants I2 (no chain break after ack) and I5 (no undetected tampering)
 * by construction: {@link #parentHash()} links events into a chain, and {@link #hash()} is the
 * SHA-256 of the canonical preimage over all other fields including {@link
 * #producerKeyFingerprint()}. Verification lives in {@code io.onde.protocol.chain.ChainVerifier}.
 *
 * <p>Implemented as a Java {@code record} with a compact constructor that defensively copies all
 * mutable fields and an explicit {@link #equals(Object)} / {@link #hashCode()} that compares byte
 * content (not array identity).
 *
 * @param hash this event's SHA-256 hash
 * @param parentHash hash of the predecessor on this shard, or {@link EventHash#GENESIS} for the
 *     first event
 * @param hlc hybrid logical clock timestamp (see prompt 01.04)
 * @param schemaHash 32-byte SHA-256 of the schema descriptor
 * @param producerKeyFingerprint 32-byte SHA-256 of the producer's DER {@code SubjectPublicKeyInfo}
 *     (see {@link io.onde.protocol.crypto.KeyFingerprint#fingerprint}) — binds the event's identity
 *     to the producer that emitted it
 * @param payload event body bytes
 * @param producerSignature ECDSA signature over the canonical preimage (see prompt 01.05)
 * @param intendedAfter causal references — empty until prompt 03.x wires causal context propagation
 */
public record OndeEvent(
        EventHash hash,
        EventHash parentHash,
        long hlc,
        byte[] schemaHash,
        byte[] producerKeyFingerprint,
        byte[] payload,
        byte[] producerSignature,
        List<EventHash> intendedAfter) {
    /**
     * Maximum number of causal references per event. Limits preimage size and memory allocation.
     * Workflows requiring more than this should use segment-level Merkle references instead of
     * individual event hashes.
     */
    public static final int MAX_INTENDED_AFTER_SIZE = 128;

    /**
     * Maximum payload size per event. For larger data, store externally and reference by hash in
     * the payload. Events approaching this limit should be reviewed — large payloads impact segment
     * rotation frequency and replication throughput.
     */
    public static final int MAX_PAYLOAD_BYTES = 10 * 1024 * 1024;

    public OndeEvent {
        Objects.requireNonNull(hash, "hash");
        Objects.requireNonNull(parentHash, "parentHash");
        Objects.requireNonNull(schemaHash, "schemaHash");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(producerSignature, "producerSignature");
        Objects.requireNonNull(intendedAfter, "intendedAfter");
        if (schemaHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "schemaHash must be " + EventHash.LENGTH + " bytes, got " + schemaHash.length);
        }
        if (producerKeyFingerprint.length != HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH) {
            throw new IllegalArgumentException(
                    "producerKeyFingerprint must be "
                            + HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH
                            + " bytes, got "
                            + producerKeyFingerprint.length);
        }
        if (payload.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "payload exceeds maximum of "
                            + MAX_PAYLOAD_BYTES
                            + " bytes, got "
                            + payload.length);
        }

        schemaHash = schemaHash.clone();
        producerKeyFingerprint = producerKeyFingerprint.clone();
        payload = payload.clone();
        producerSignature = producerSignature.clone();
        intendedAfter = List.copyOf(intendedAfter);

        if (intendedAfter.size() > MAX_INTENDED_AFTER_SIZE) {
            throw new IllegalArgumentException(
                    "intendedAfter exceeds maximum of "
                            + MAX_INTENDED_AFTER_SIZE
                            + " references, got "
                            + intendedAfter.size());
        }
    }

    @Override
    public byte[] schemaHash() {
        return schemaHash.clone();
    }

    @Override
    public byte[] producerKeyFingerprint() {
        return producerKeyFingerprint.clone();
    }

    @Override
    public byte[] payload() {
        return payload.clone();
    }

    @Override
    public byte[] producerSignature() {
        return producerSignature.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof OndeEvent other)) return false;
        return hlc == other.hlc
                && hash.equals(other.hash)
                && parentHash.equals(other.parentHash)
                && Arrays.equals(schemaHash, other.schemaHash)
                && Arrays.equals(producerKeyFingerprint, other.producerKeyFingerprint)
                && Arrays.equals(payload, other.payload)
                && Arrays.equals(producerSignature, other.producerSignature)
                && intendedAfter.equals(other.intendedAfter);
    }

    @Override
    public int hashCode() {
        int result = hash.hashCode();
        result = 31 * result + parentHash.hashCode();
        result = 31 * result + Long.hashCode(hlc);
        result = 31 * result + Arrays.hashCode(schemaHash);
        result = 31 * result + Arrays.hashCode(producerKeyFingerprint);
        result = 31 * result + Arrays.hashCode(payload);
        result = 31 * result + Arrays.hashCode(producerSignature);
        result = 31 * result + intendedAfter.hashCode();
        return result;
    }

    @Override
    public String toString() {
        return "OndeEvent[hash="
                + hash
                + ", parent="
                + parentHash
                + ", hlc="
                + hlc
                + ", payloadBytes="
                + payload.length
                + ", intendedAfter="
                + intendedAfter.size()
                + "]";
    }
}
