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

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import io.onde.protocol.compound.proto.CompoundPayload;
import io.onde.protocol.compound.proto.SubEvent;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Encode/decode the {@link CompoundPayload} bytes carried inside an OndeEvent's payload field (T22,
 * prompt 03.05). Owns the magic-prefix detection that lets a consumer recognise a compound without
 * parsing protobuf, and the merkle-root computation that integrity-protects the sub-events.
 *
 * <h2>Wire layout of the payload bytes</h2>
 *
 * <pre>
 *   offset 0..3 : MAGIC ("OCP1") — distinguishes a compound payload from regular event payload
 *                                  bytes. Without this guard, proto3 parsers happily parse
 *                                  arbitrary bytes as CompoundPayload (unknown fields are kept
 *                                  silently), so we'd false-positive every regular event.
 *   offset 4..N : protobuf-serialised CompoundPayload (merkle_root + sub_events list)
 * </pre>
 *
 * <h2>Sub-event identity</h2>
 *
 * <p>Each sub-event's {@code sub_hash} is {@code SHA-256(event_type_utf8 || 0x00 || payload)}. The
 * 0x00 separator prevents a length-extension trick where a different (type, payload) split could
 * collide on the same sub_hash. Tree leaves are the sub_hash values; internal nodes are {@code
 * SHA-256(left || right)}; an odd-count level promotes the unpaired right-most node unchanged.
 * {@code merkle_root} is the root of that tree, or 32 zero bytes for an empty compound.
 */
public final class CompoundEventCodec {

    /** Magic prefix that marks a compound payload. UTF-8 of {@code "OCP1"}. 4 bytes. */
    public static final byte[] MAGIC = {0x4F, 0x43, 0x50, 0x31};

    /** Length of the magic prefix. */
    public static final int MAGIC_LENGTH = MAGIC.length;

    /**
     * Maximum sub-events permitted in a single compound (week-3 audit fix, finding 3.1). Bounds the
     * O(N) merkle-root computation and prevents memory exhaustion via malicious or buggy compound
     * submissions.
     *
     * <p>65,536 sub-events accommodates legitimate use cases (batch order approvals, bulk inventory
     * updates) while preventing denial-of-service through allocation pressure. A compound at this
     * limit serialises to roughly {@code 64 KiB * sub-event size} of payload — still in the same
     * order of magnitude as a single segment record.
     */
    public static final int MAX_SUBEVENT_COUNT = 65_536;

    /** Domain separator inside the sub-event hash preimage. */
    private static final byte[] SUB_HASH_SEPARATOR = {0x00};

    private CompoundEventCodec() {
        // utility class — not instantiable
    }

    /**
     * Encode a list of (eventType, payload) pairs into compound payload bytes — magic + proto.
     * Computes each sub-event's {@code sub_hash} and the overall merkle root deterministically.
     *
     * @param subEvents ordered list of sub-events; iteration order is preserved end-to-end
     */
    public static byte[] encode(List<SubEventInput> subEvents) {
        Objects.requireNonNull(subEvents, "subEvents");
        if (subEvents.isEmpty()) {
            throw new IllegalArgumentException(
                    "compound must contain at least one sub-event — empty compounds break the"
                            + " atomicity contract by representing nothing");
        }

        List<SubEvent> protoSubs = new ArrayList<>(subEvents.size());
        List<byte[]> subHashes = new ArrayList<>(subEvents.size());
        for (SubEventInput in : subEvents) {
            byte[] subHash = subHash(in.eventType(), in.payload());
            subHashes.add(subHash);
            protoSubs.add(
                    SubEvent.newBuilder()
                            .setEventType(in.eventType())
                            .setPayload(ByteString.copyFrom(in.payload()))
                            .setSubHash(ByteString.copyFrom(subHash))
                            .build());
        }
        byte[] merkleRoot = merkleRoot(subHashes);

        CompoundPayload payload =
                CompoundPayload.newBuilder()
                        .setMerkleRoot(ByteString.copyFrom(merkleRoot))
                        .addAllSubEvents(protoSubs)
                        .build();

        byte[] proto = payload.toByteArray();
        byte[] out = new byte[MAGIC_LENGTH + proto.length];
        System.arraycopy(MAGIC, 0, out, 0, MAGIC_LENGTH);
        System.arraycopy(proto, 0, out, MAGIC_LENGTH, proto.length);
        return out;
    }

    /** True iff {@code payload} starts with the compound magic prefix. */
    public static boolean isCompoundPayload(byte[] payload) {
        if (payload == null || payload.length < MAGIC_LENGTH) {
            return false;
        }
        for (int i = 0; i < MAGIC_LENGTH; i++) {
            if (payload[i] != MAGIC[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * Decode compound payload bytes back into the {@link CompoundPayload} protobuf, or empty if
     * {@code payload} doesn't carry the magic prefix or fails to parse cleanly. Lenient on extra
     * bytes after the proto (proto3 parser handles those).
     */
    public static Optional<CompoundPayload> tryDecode(byte[] payload) {
        if (!isCompoundPayload(payload)) {
            return Optional.empty();
        }
        try {
            CompoundPayload parsed =
                    CompoundPayload.parseFrom(
                            Arrays.copyOfRange(payload, MAGIC_LENGTH, payload.length));
            return Optional.of(parsed);
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }

    /**
     * Recompute the merkle root from a {@link CompoundPayload}'s sub-events and verify that it
     * matches the stored {@code merkle_root} field.
     *
     * <p><strong>IMPORTANT — defence in depth, not the authoritative tamper detector.</strong> The
     * authoritative integrity check for a compound is {@link
     * io.onde.protocol.chain.ChainVerifier}'s hash recomputation, which protects the entire
     * compound payload (including the {@code merkle_root} field itself) via the chain-hash
     * preimage. A consumer that trusts ONLY {@code merkleRootMatches} could miss a tampering that
     * adjusts both the merkle root AND the sub-events consistently — internally self-consistent but
     * different from the bytes the producer signed. To detect such tampering, the consumer must
     * also walk the chain hash via {@link io.onde.protocol.chain.ChainVerifier#verify}.
     *
     * <p>Use cases for {@code merkleRootMatches}:
     *
     * <ul>
     *   <li>Fast integrity check without a full chain walk
     *   <li>Internal consistency assertion in tests
     *   <li>Sanity check before expensive sub-event processing
     * </ul>
     *
     * <p>For authoritative tamper detection, always rely on {@code ChainVerifier} — not this
     * method.
     *
     * <p>Returns {@code false} on a malformed payload (empty sub-events list, etc.) rather than
     * propagating the underlying exception, so callers can treat this as a pure predicate.
     */
    public static boolean merkleRootMatches(CompoundPayload payload) {
        Objects.requireNonNull(payload, "payload");
        if (payload.getSubEventsCount() == 0) {
            return false;
        }
        List<byte[]> hashes = new ArrayList<>(payload.getSubEventsCount());
        for (SubEvent sub : payload.getSubEventsList()) {
            hashes.add(sub.getSubHash().toByteArray());
        }
        byte[] expected;
        try {
            expected = merkleRoot(hashes);
        } catch (IllegalArgumentException e) {
            // Out-of-bounds sub-event count etc. — payload is malformed, not a valid compound.
            return false;
        }
        return Arrays.equals(expected, payload.getMerkleRoot().toByteArray());
    }

    // -------------------------------------------------------------------------
    // Hashing primitives
    // -------------------------------------------------------------------------

    /** Domain-separated sub-event hash: {@code SHA-256(event_type_utf8 || 0x00 || payload)}. */
    public static byte[] subHash(String eventType, byte[] payload) {
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(payload, "payload");
        MessageDigest md = sha256();
        md.update(eventType.getBytes(StandardCharsets.UTF_8));
        md.update(SUB_HASH_SEPARATOR);
        md.update(payload);
        return md.digest();
    }

    /**
     * Build a binary merkle tree over {@code leafHashes} and return the root. Rejects empty input
     * (a compound with zero sub-events has no atomic-batch meaning, and {@link #encode} already
     * refuses one) and rejects more than {@link #MAX_SUBEVENT_COUNT} entries to bound the O(N)
     * memory + CPU cost (week-3 audit fix, finding 3.1).
     */
    public static byte[] merkleRoot(List<byte[]> leafHashes) {
        Objects.requireNonNull(leafHashes, "leafHashes");
        if (leafHashes.isEmpty()) {
            throw new IllegalArgumentException("leafHashes must contain at least one entry");
        }
        if (leafHashes.size() > MAX_SUBEVENT_COUNT) {
            throw new IllegalArgumentException(
                    "Compound exceeds maximum sub-event count: "
                            + leafHashes.size()
                            + " > "
                            + MAX_SUBEVENT_COUNT);
        }
        List<byte[]> level = new ArrayList<>(leafHashes);
        while (level.size() > 1) {
            List<byte[]> next = new ArrayList<>((level.size() + 1) / 2);
            for (int i = 0; i < level.size(); i += 2) {
                if (i + 1 < level.size()) {
                    MessageDigest md = sha256();
                    md.update(level.get(i));
                    md.update(level.get(i + 1));
                    next.add(md.digest());
                } else {
                    // Odd-count level: the lone right-most node promotes unchanged. RFC 6962
                    // takes the same approach — duplicating the node would produce a different
                    // root than promoting it, but neither is wrong; we pick promotion for
                    // determinism with the smallest constant.
                    next.add(level.get(i));
                }
            }
            level = next;
        }
        return level.get(0);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * Input pair for {@link #encode(List)} — type tag plus opaque payload bytes. Defensive copy of
     * {@code payload} on construction so the caller cannot mutate the encoded compound.
     */
    public record SubEventInput(String eventType, byte[] payload) {
        public SubEventInput {
            Objects.requireNonNull(eventType, "eventType");
            if (eventType.isEmpty()) {
                throw new IllegalArgumentException("eventType must not be empty");
            }
            Objects.requireNonNull(payload, "payload");
            payload = payload.clone();
        }

        @Override
        public byte[] payload() {
            return payload.clone();
        }
    }
}
