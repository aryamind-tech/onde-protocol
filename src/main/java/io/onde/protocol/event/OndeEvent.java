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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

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
 * <h2>Multi-party signing (D49)</h2>
 *
 * <p>Events MAY be signed by multiple producers. The signing mode is captured by {@link
 * #multiPartyMode()}:
 *
 * <ul>
 *   <li>{@link MultiPartyMode#NONE} — single-party event (the v3.0.7 default). The preimage is the
 *       v3.0.7 §3.3 byte layout with NO multi-party block. {@link #additionalSigners()} is empty,
 *       {@link #signatures()} is a singleton list containing {@link #producerSignature()}, and
 *       {@link #thresholdRequired()} is {@code 0}. **D43.5 byte-identity preserved end-to-end:**
 *       a single-party event constructed via the legacy 8-arg constructor produces identical
 *       preimage bytes, identical hash, identical encoded form to a v3.0.7 event with the same
 *       inputs.
 *   <li>{@link MultiPartyMode#REQUIRED_ALL} — every signer in {@code [primary] ∪
 *       additionalSigners} MUST contribute a valid signature. {@link #signatures()} is parallel to
 *       that ordered signer list (size {@code 1 + additionalSigners.size()}).
 *   <li>{@link MultiPartyMode#THRESHOLD} — at least {@link #thresholdRequired()} signatures from
 *       the signer set must validate; {@link #signatures()} carries those present, in the same
 *       canonical order as the signer set (entries for non-signing members are absent — the list
 *       is the actual signing subset).
 * </ul>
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
 * @param producerSignature ECDSA signature over the canonical preimage (see prompt 01.05). For
 *     multi-party events this is the PRIMARY signer's signature (i.e. {@code signatures.get(0)} in
 *     {@code REQUIRED_ALL} mode; the primary signer's signature, if present, in {@code THRESHOLD}
 *     mode — otherwise an empty array).
 * @param intendedAfter causal references — empty until prompt 03.x wires causal context propagation
 * @param multiPartyMode the multi-party signing mode (D49.1, D49.2)
 * @param additionalSigners the additional signer fingerprints beyond the primary (D49.1, D49.2);
 *     each entry is a 32-byte SHA-256 fingerprint
 * @param signatures the ordered DER-encoded ECDSA signatures (D49.4); for {@link
 *     MultiPartyMode#NONE} this is exactly {@code [producerSignature]}; for {@link
 *     MultiPartyMode#REQUIRED_ALL} the list is parallel-indexed with {@code [primary] ∪
 *     additionalSigners}; for {@link MultiPartyMode#THRESHOLD} the list contains the actually-
 *     signing subset, in canonical order
 * @param thresholdRequired the {@code M} in M-of-N for {@link MultiPartyMode#THRESHOLD}; {@code 0}
 *     for {@link MultiPartyMode#NONE} and {@link MultiPartyMode#REQUIRED_ALL}
 */
public record OndeEvent(
        EventHash hash,
        EventHash parentHash,
        long hlc,
        byte[] schemaHash,
        byte[] producerKeyFingerprint,
        byte[] payload,
        byte[] producerSignature,
        List<EventHash> intendedAfter,
        MultiPartyMode multiPartyMode,
        List<byte[]> additionalSigners,
        List<byte[]> signatures,
        int thresholdRequired) {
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

    /** Maximum number of additional signers for a multi-party event (D49). */
    public static final int MAX_ADDITIONAL_SIGNERS = 64;

    public OndeEvent {
        Objects.requireNonNull(hash, "hash");
        Objects.requireNonNull(parentHash, "parentHash");
        Objects.requireNonNull(schemaHash, "schemaHash");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(producerSignature, "producerSignature");
        Objects.requireNonNull(intendedAfter, "intendedAfter");
        Objects.requireNonNull(multiPartyMode, "multiPartyMode");
        Objects.requireNonNull(additionalSigners, "additionalSigners");
        Objects.requireNonNull(signatures, "signatures");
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
        if (additionalSigners.size() > MAX_ADDITIONAL_SIGNERS) {
            throw new IllegalArgumentException(
                    "additionalSigners exceeds maximum of "
                            + MAX_ADDITIONAL_SIGNERS
                            + " entries, got "
                            + additionalSigners.size());
        }
        for (byte[] s : additionalSigners) {
            Objects.requireNonNull(s, "additionalSigners entry");
            if (s.length != HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH) {
                throw new IllegalArgumentException(
                        "additionalSigners entry must be "
                                + HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH
                                + " bytes, got "
                                + s.length);
            }
        }
        for (byte[] s : signatures) {
            Objects.requireNonNull(s, "signatures entry");
        }
        // Mode-specific invariants.
        switch (multiPartyMode) {
            case NONE -> {
                if (!additionalSigners.isEmpty()) {
                    throw new IllegalArgumentException(
                            "single-party event MUST have empty additionalSigners; got "
                                    + additionalSigners.size());
                }
                if (thresholdRequired != 0) {
                    throw new IllegalArgumentException(
                            "single-party event MUST have thresholdRequired = 0; got "
                                    + thresholdRequired);
                }
                if (signatures.size() != 1
                        || !Arrays.equals(signatures.get(0), producerSignature)) {
                    throw new IllegalArgumentException(
                            "single-party event MUST have signatures = [producerSignature];"
                                    + " size="
                                    + signatures.size());
                }
            }
            case REQUIRED_ALL -> {
                if (additionalSigners.isEmpty()) {
                    throw new IllegalArgumentException(
                            "REQUIRED_ALL event MUST have at least one additional signer");
                }
                int expectedSigs = 1 + additionalSigners.size();
                if (signatures.size() != expectedSigs) {
                    throw new IllegalArgumentException(
                            "REQUIRED_ALL signatures count must equal 1 + additionalSigners ("
                                    + expectedSigs
                                    + "); got "
                                    + signatures.size());
                }
                if (thresholdRequired != 0) {
                    throw new IllegalArgumentException(
                            "REQUIRED_ALL event MUST have thresholdRequired = 0; got "
                                    + thresholdRequired);
                }
                if (!Arrays.equals(signatures.get(0), producerSignature)) {
                    throw new IllegalArgumentException(
                            "REQUIRED_ALL signatures[0] MUST equal producerSignature");
                }
                rejectDuplicateSigners(producerKeyFingerprint, additionalSigners);
            }
            case THRESHOLD -> {
                if (additionalSigners.isEmpty()) {
                    throw new IllegalArgumentException(
                            "THRESHOLD event MUST have at least one additional signer");
                }
                int totalSigners = 1 + additionalSigners.size();
                if (thresholdRequired < 1 || thresholdRequired > totalSigners) {
                    throw new IllegalArgumentException(
                            "THRESHOLD thresholdRequired must be in [1, "
                                    + totalSigners
                                    + "]; got "
                                    + thresholdRequired);
                }
                if (signatures.size() < thresholdRequired
                        || signatures.size() > totalSigners) {
                    throw new IllegalArgumentException(
                            "THRESHOLD signatures count must be in [thresholdRequired ("
                                    + thresholdRequired
                                    + "), totalSigners ("
                                    + totalSigners
                                    + ")]; got "
                                    + signatures.size());
                }
                rejectDuplicateSigners(producerKeyFingerprint, additionalSigners);
            }
        }

        schemaHash = schemaHash.clone();
        producerKeyFingerprint = producerKeyFingerprint.clone();
        payload = payload.clone();
        producerSignature = producerSignature.clone();
        intendedAfter = List.copyOf(intendedAfter);
        additionalSigners = deepCopy(additionalSigners);
        signatures = deepCopy(signatures);

        if (intendedAfter.size() > MAX_INTENDED_AFTER_SIZE) {
            throw new IllegalArgumentException(
                    "intendedAfter exceeds maximum of "
                            + MAX_INTENDED_AFTER_SIZE
                            + " references, got "
                            + intendedAfter.size());
        }
    }

    /**
     * Single-party (legacy) constructor. Equivalent to passing {@link MultiPartyMode#NONE},
     * an empty {@link #additionalSigners()}, {@code [producerSignature]} as {@link
     * #signatures()}, and {@code 0} as {@link #thresholdRequired()}. Preserves D43.5
     * byte-identity for every legacy call site.
     */
    public OndeEvent(
            EventHash hash,
            EventHash parentHash,
            long hlc,
            byte[] schemaHash,
            byte[] producerKeyFingerprint,
            byte[] payload,
            byte[] producerSignature,
            List<EventHash> intendedAfter) {
        this(
                hash,
                parentHash,
                hlc,
                schemaHash,
                producerKeyFingerprint,
                payload,
                producerSignature,
                intendedAfter,
                MultiPartyMode.NONE,
                List.of(),
                List.of(producerSignature),
                0);
    }

    private static List<byte[]> deepCopy(List<byte[]> in) {
        if (in.isEmpty()) {
            return List.of();
        }
        List<byte[]> out = new ArrayList<>(in.size());
        for (byte[] e : in) {
            out.add(e.clone());
        }
        return Collections.unmodifiableList(out);
    }

    private static void rejectDuplicateSigners(
            byte[] primary, List<byte[]> additional) {
        Set<String> seen = new HashSet<>();
        seen.add(hex(primary));
        for (byte[] s : additional) {
            String h = hex(s);
            if (!seen.add(h)) {
                throw new IllegalArgumentException(
                        "duplicate signer fingerprint in multi-party event: " + h);
            }
        }
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(String.format("%02x", x & 0xff));
        }
        return sb.toString();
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
    public List<byte[]> additionalSigners() {
        // List is unmodifiable; defensive-copy each entry.
        List<byte[]> out = new ArrayList<>(additionalSigners.size());
        for (byte[] e : additionalSigners) {
            out.add(e.clone());
        }
        return Collections.unmodifiableList(out);
    }

    @Override
    public List<byte[]> signatures() {
        List<byte[]> out = new ArrayList<>(signatures.size());
        for (byte[] e : signatures) {
            out.add(e.clone());
        }
        return Collections.unmodifiableList(out);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof OndeEvent other)) return false;
        if (!(hlc == other.hlc
                && hash.equals(other.hash)
                && parentHash.equals(other.parentHash)
                && Arrays.equals(schemaHash, other.schemaHash)
                && Arrays.equals(producerKeyFingerprint, other.producerKeyFingerprint)
                && Arrays.equals(payload, other.payload)
                && Arrays.equals(producerSignature, other.producerSignature)
                && intendedAfter.equals(other.intendedAfter)
                && multiPartyMode == other.multiPartyMode
                && thresholdRequired == other.thresholdRequired)) {
            return false;
        }
        return byteListsEqual(additionalSigners, other.additionalSigners)
                && byteListsEqual(signatures, other.signatures);
    }

    private static boolean byteListsEqual(List<byte[]> a, List<byte[]> b) {
        if (a.size() != b.size()) return false;
        for (int i = 0; i < a.size(); i++) {
            if (!Arrays.equals(a.get(i), b.get(i))) return false;
        }
        return true;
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
        result = 31 * result + multiPartyMode.hashCode();
        result = 31 * result + thresholdRequired;
        for (byte[] s : additionalSigners) {
            result = 31 * result + Arrays.hashCode(s);
        }
        for (byte[] s : signatures) {
            result = 31 * result + Arrays.hashCode(s);
        }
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
                + (multiPartyMode == MultiPartyMode.NONE
                        ? ""
                        : ", multiParty="
                                + multiPartyMode
                                + ", signers="
                                + (1 + additionalSigners.size())
                                + ", signatures="
                                + signatures.size()
                                + (multiPartyMode == MultiPartyMode.THRESHOLD
                                        ? ", required=" + thresholdRequired
                                        : ""))
                + "]";
    }
}
