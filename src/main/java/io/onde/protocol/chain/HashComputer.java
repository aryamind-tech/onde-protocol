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
package io.onde.protocol.chain;

import io.onde.protocol.event.EventHash;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Objects;

/**
 * Deterministic SHA-256 hashing of an {@link io.onde.protocol.event.OndeEvent}'s preimage.
 * Implements the binding between an event's identity and its content that underpins invariants I2
 * and I5.
 *
 * <h2>Canonical preimage layout (T5 — Write Path; T1 §3; T28 §19.2)</h2>
 *
 * <p>Authoritative wire contract for the hash chain. All multi-byte integers are big-endian. {@code
 * ||} denotes concatenation. Total preimage size in bytes is {@code 32 + 8 + 32 + 32 + 4 + (N*32) +
 * 4 + payload.length = 112 + N*32 + payload.length}.
 *
 * <pre>
 *   offset  size  field                       description
 *   ------  ----  -------------------------   ---------------------------------------------
 *      0    32    parent_hash                 raw bytes of the predecessor's EventHash
 *     32     8    hlc                         big-endian signed long (HybridLogicalClock)
 *     40    32    schema_hash                 raw bytes of the schema descriptor's SHA-256
 *     72    32    producer_key_fingerprint    SHA-256 of the producer's DER public key
 *    104     4    intended_after_byte_len     big-endian int = N * 32  (N = list size)
 *    108   N*32   intended_after              concatenated raw bytes of each EventHash, in order
 *  108+N*32  4    payload_byte_len            big-endian int = payload.length
 *  112+N*32  M    payload                     raw payload bytes (M = payload_byte_len)
 * </pre>
 *
 * <p>The byte length (not entry count) is used as the prefix for both variable-length fields so
 * that both follow the same wire convention. With fixed 32-byte hashes the entry count is
 * recoverable by dividing.
 *
 * <p><strong>Producer identity:</strong> {@code producer_key_fingerprint} is the SHA-256 of the
 * producer's X.509 DER {@code SubjectPublicKeyInfo} (see {@link
 * io.onde.protocol.crypto.KeyFingerprint#fingerprint}). Including it in the preimage binds every
 * event hash to a specific producer identity, satisfying T1 §3 and T28 §19.2. Authenticity is
 * additionally provided out-of-band by the producer's ECDSA signature over the same preimage bytes
 * (see {@link io.onde.protocol.crypto.EventSigner}).
 *
 * <p>Not in the preimage: the producer's ECDSA signature itself (chicken-and-egg) and any sequence
 * number — chain order is recovered from {@code parent_hash} links.
 *
 * <p>This format is a wire contract: it must never change without versioning. There is no version
 * field in the preimage today (week 1) — schema versioning lands in prompt 03.x and will introduce
 * a {@code schema_hash}-driven evolution path. Until then, any change to the layout above
 * invalidates every previously-stored event and is a breaking change for the whole project.
 *
 * <p>{@link #preimage(EventHash, long, byte[], byte[], byte[], List)} is exposed so the {@link
 * io.onde.protocol.crypto.EventSigner} signs exactly the same byte sequence that {@link
 * #computeHash(EventHash, long, byte[], byte[], byte[], List)} hashes — one canonical preimage,
 * hashed for identity and signed for authenticity.
 */
public final class HashComputer {

    /** Length of the producer key fingerprint in bytes (SHA-256 of DER). */
    public static final int PRODUCER_KEY_FINGERPRINT_LENGTH = 32;

    private static final int LONG_BYTES = 8;
    private static final int INT_BYTES = 4;

    private HashComputer() {}

    /** Compute the SHA-256 of the canonical preimage for an event. */
    public static EventHash computeHash(
            EventHash parentHash,
            long hlc,
            byte[] schemaHash,
            byte[] producerKeyFingerprint,
            byte[] payload,
            List<EventHash> intendedAfter) {
        return new EventHash(
                newSha256()
                        .digest(
                                preimage(
                                        parentHash,
                                        hlc,
                                        schemaHash,
                                        producerKeyFingerprint,
                                        payload,
                                        intendedAfter)));
    }

    /**
     * Materialise the canonical preimage bytes for an event. Used by both {@link #computeHash} and
     * the producer signer so identity and signature are bound to the exact same byte sequence.
     */
    public static byte[] preimage(
            EventHash parentHash,
            long hlc,
            byte[] schemaHash,
            byte[] producerKeyFingerprint,
            byte[] payload,
            List<EventHash> intendedAfter) {
        Objects.requireNonNull(parentHash, "parentHash");
        Objects.requireNonNull(schemaHash, "schemaHash");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(intendedAfter, "intendedAfter");
        if (schemaHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "schemaHash must be " + EventHash.LENGTH + " bytes, got " + schemaHash.length);
        }
        if (producerKeyFingerprint.length != PRODUCER_KEY_FINGERPRINT_LENGTH) {
            throw new IllegalArgumentException(
                    "producerKeyFingerprint must be "
                            + PRODUCER_KEY_FINGERPRINT_LENGTH
                            + " bytes, got "
                            + producerKeyFingerprint.length);
        }
        long intendedBytesLong = (long) intendedAfter.size() * EventHash.LENGTH;
        if (intendedBytesLong > Integer.MAX_VALUE) {
            throw new IllegalArgumentException(
                    "intendedAfter list too large: " + intendedAfter.size());
        }
        int intendedBytes = (int) intendedBytesLong;
        int total =
                EventHash.LENGTH
                        + LONG_BYTES
                        + EventHash.LENGTH
                        + PRODUCER_KEY_FINGERPRINT_LENGTH
                        + INT_BYTES
                        + intendedBytes
                        + INT_BYTES
                        + payload.length;
        ByteArrayOutputStream baos = new ByteArrayOutputStream(total);
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.write(parentHash.toByteArray());
            dos.writeLong(hlc);
            dos.write(schemaHash);
            dos.write(producerKeyFingerprint);
            dos.writeInt(intendedBytes);
            for (EventHash h : intendedAfter) {
                dos.write(h.toByteArray());
            }
            dos.writeInt(payload.length);
            dos.write(payload);
        } catch (IOException e) {
            // ByteArrayOutputStream never throws — but the API forces us to handle it.
            throw new UncheckedIOException("preimage assembly failed", e);
        }
        return baos.toByteArray();
    }

    static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is required by every conforming JRE.
            throw new IllegalStateException("SHA-256 unavailable in this JRE", e);
        }
    }
}
