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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import io.onde.protocol.event.EventHash;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class HashComputerTest {

    private static final byte[] ZERO_PKFP = new byte[HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH];
    private static final byte[] PKFP_33 =
            filled(HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH, 0x33);

    private static byte[] filled(int len, int value) {
        byte[] b = new byte[len];
        Arrays.fill(b, (byte) value);
        return b;
    }

    /**
     * Known-answer test 1: all-zero parent / schema / producer-key-fingerprint, hlc=1, no
     * intended_after, payload "hello". Hash computed independently with Python's hashlib.sha256
     * over the documented preimage layout.
     *
     * <pre>
     *   import hashlib, struct
     *   pre = (bytes(32) + struct.pack(">q", 1) + bytes(32) + bytes(32)
     *          + struct.pack(">i", 0) + struct.pack(">i", 5) + b"hello")
     *   hashlib.sha256(pre).hexdigest()
     *   # 40c657f7048f4da3b2dc77a33656f18a61e922fcb2cc562da4496ca232e13459
     * </pre>
     */
    @Test
    void knownAnswerEmptyIntendedAfter() {
        EventHash got =
                HashComputer.computeHash(
                        EventHash.GENESIS,
                        1L,
                        new byte[EventHash.LENGTH],
                        ZERO_PKFP,
                        "hello".getBytes(),
                        List.of());
        assertEquals(
                "40c657f7048f4da3b2dc77a33656f18a61e922fcb2cc562da4496ca232e13459", got.toHex());
    }

    /**
     * Known-answer test 2: parent=0x11..., schema=0x22..., producer-key-fingerprint=0x33...,
     * hlc=0xDEADBEEFCAFEBABE, one intended_after entry of 0xAA..., payload "world". Expected hash
     * computed via Python's hashlib.sha256.
     */
    @Test
    void knownAnswerOneIntendedAfter() {
        EventHash got =
                HashComputer.computeHash(
                        new EventHash(filled(32, 0x11)),
                        0xDEADBEEFCAFEBABEL,
                        filled(32, 0x22),
                        PKFP_33,
                        "world".getBytes(),
                        List.of(new EventHash(filled(32, 0xAA))));
        assertEquals(
                "e7747c38811baf0bfa8b3320f0a377f0921aea4fa7000e85868f93de5304527e", got.toHex());
    }

    /**
     * Known-answer test 3: same as test 2 but with two intended_after entries — verifies the list
     * iterates in order.
     */
    @Test
    void knownAnswerTwoIntendedAfter() {
        EventHash got =
                HashComputer.computeHash(
                        new EventHash(filled(32, 0x11)),
                        0xDEADBEEFCAFEBABEL,
                        filled(32, 0x22),
                        PKFP_33,
                        "world".getBytes(),
                        List.of(new EventHash(filled(32, 0xAA)), new EventHash(filled(32, 0xBB))));
        assertEquals(
                "073ad2a432fa87fd8ee9b96c6411c9cc536f6c0f121ca71de87cd3e259c95d46", got.toHex());
    }

    /**
     * Empty vs one vs many intended_after entries must each produce a distinct hash — this is the
     * property that makes I5 (no undetected tampering) hold for causal references.
     */
    @Test
    void distinctIntendedAfterListsProduceDistinctHashes() {
        EventHash parent = new EventHash(filled(32, 0x11));
        long hlc = 0xDEADBEEFCAFEBABEL;
        byte[] schema = filled(32, 0x22);
        byte[] payload = "world".getBytes();

        EventHash empty =
                HashComputer.computeHash(parent, hlc, schema, PKFP_33, payload, List.of());
        EventHash one =
                HashComputer.computeHash(
                        parent,
                        hlc,
                        schema,
                        PKFP_33,
                        payload,
                        List.of(new EventHash(filled(32, 0xAA))));
        EventHash two =
                HashComputer.computeHash(
                        parent,
                        hlc,
                        schema,
                        PKFP_33,
                        payload,
                        List.of(new EventHash(filled(32, 0xAA)), new EventHash(filled(32, 0xBB))));

        assertNotEquals(empty, one);
        assertNotEquals(one, two);
        assertNotEquals(empty, two);

        // Cross-check: matches the KAT4 we generated independently.
        assertEquals(
                "4e51ee9068034675ee33f436ab91df70027013f89c9f2de565810fe7baefd050", empty.toHex());
    }

    /** Order of intended_after entries is part of the preimage. */
    @Test
    void intendedAfterOrderMatters() {
        EventHash parent = EventHash.GENESIS;
        byte[] schema = new byte[EventHash.LENGTH];
        byte[] payload = "x".getBytes();
        EventHash a = new EventHash(filled(32, 0xAA));
        EventHash b = new EventHash(filled(32, 0xBB));

        EventHash ab =
                HashComputer.computeHash(parent, 0L, schema, ZERO_PKFP, payload, List.of(a, b));
        EventHash ba =
                HashComputer.computeHash(parent, 0L, schema, ZERO_PKFP, payload, List.of(b, a));
        assertNotEquals(ab, ba);
    }

    @Test
    void identicalInputsProduceIdenticalHash() {
        EventHash a =
                HashComputer.computeHash(
                        EventHash.GENESIS,
                        42L,
                        new byte[32],
                        ZERO_PKFP,
                        "abc".getBytes(),
                        List.of());
        EventHash b =
                HashComputer.computeHash(
                        EventHash.GENESIS,
                        42L,
                        new byte[32],
                        ZERO_PKFP,
                        "abc".getBytes(),
                        List.of());
        assertEquals(a, b);
    }

    /**
     * Pin the exact byte layout of the preimage as specified in T5 / T1 §3 / T28 §19.2:
     *
     * <pre>
     *   parentHash || hlc(8 BE) || schemaHash || producerKeyFingerprint(32) ||
     *   intendedAfter_byte_len(4 BE) || intendedAfter || payload_byte_len(4 BE) || payload
     * </pre>
     *
     * <p>Guards against drift in the wire format (field reordering, swapped endianness, missing
     * length prefix, omitted producer key) that would still produce a self-consistent SHA-256 but
     * would silently break interop with any independent verifier.
     */
    @Test
    void preimageMatchesT5ByteLayoutExactly() {
        EventHash parent = new EventHash(filled(32, 0x11));
        long hlc = 0xCAFEBABEDEADBEEFL;
        byte[] schema = filled(32, 0x22);
        byte[] pkfp = PKFP_33;
        EventHash ia0 = new EventHash(filled(32, 0xAA));
        EventHash ia1 = new EventHash(filled(32, 0xBB));
        byte[] payload = "payload-bytes".getBytes();

        byte[] preimage =
                HashComputer.preimage(parent, hlc, schema, pkfp, payload, List.of(ia0, ia1));

        // Total: 32 (parent) + 8 (hlc) + 32 (schema) + 32 (pkfp) + 4 (ia_len) + 64 (2*32 ia)
        //      + 4 (payload_len) + 13 (payload) = 189 bytes
        int expectedLen = 32 + 8 + 32 + 32 + 4 + (2 * 32) + 4 + payload.length;
        assertEquals(expectedLen, preimage.length, "preimage total length");

        ByteBuffer view = ByteBuffer.wrap(preimage).order(ByteOrder.BIG_ENDIAN);

        // [0, 32) parent_hash
        byte[] parentSlice = new byte[32];
        view.get(parentSlice);
        assertArrayEquals(filled(32, 0x11), parentSlice, "parent_hash @ [0, 32)");

        // [32, 40) hlc
        assertEquals(hlc, view.getLong(), "hlc @ [32, 40)");

        // [40, 72) schema_hash
        byte[] schemaSlice = new byte[32];
        view.get(schemaSlice);
        assertArrayEquals(filled(32, 0x22), schemaSlice, "schema_hash @ [40, 72)");

        // [72, 104) producer_key_fingerprint  (NEW field — this is the load-bearing assertion)
        byte[] pkfpSlice = new byte[32];
        view.get(pkfpSlice);
        assertArrayEquals(pkfp, pkfpSlice, "producer_key_fingerprint @ [72, 104)");

        // [104, 108) intended_after_byte_len = 64
        assertEquals(64, view.getInt(), "intended_after_byte_len @ [104, 108)");

        // [108, 140) intended_after[0]
        byte[] ia0Slice = new byte[32];
        view.get(ia0Slice);
        assertArrayEquals(filled(32, 0xAA), ia0Slice, "intended_after[0] @ [108, 140)");

        // [140, 172) intended_after[1]
        byte[] ia1Slice = new byte[32];
        view.get(ia1Slice);
        assertArrayEquals(filled(32, 0xBB), ia1Slice, "intended_after[1] @ [140, 172)");

        // [172, 176) payload_byte_len
        assertEquals(payload.length, view.getInt(), "payload_byte_len @ [172, 176)");

        // [176, 189) payload bytes
        byte[] payloadSlice = new byte[payload.length];
        view.get(payloadSlice);
        assertArrayEquals(payload, payloadSlice, "payload @ [176, 189)");

        assertEquals(0, view.remaining(), "no trailing bytes");

        // Cross-check via independent Python hashlib — ties layout AND hash output to a known
        // answer in one shot:
        //   import hashlib, struct
        //   pre = (bytes([0x11]*32) + struct.pack(">q", -3819410105021120785) + bytes([0x22]*32)
        //          + bytes([0x33]*32) + struct.pack(">i", 64)
        //          + bytes([0xAA]*32) + bytes([0xBB]*32) + struct.pack(">i", 13) +
        // b"payload-bytes")
        //   hashlib.sha256(pre).hexdigest()
        //   # 984527230001f57c351cedb238c45bd59f4090252dfa992bad814cabb42f3eb8
        EventHash hash =
                HashComputer.computeHash(parent, hlc, schema, pkfp, payload, List.of(ia0, ia1));
        assertEquals(
                "984527230001f57c351cedb238c45bd59f4090252dfa992bad814cabb42f3eb8",
                hash.toHex(),
                "SHA-256 of the T5 preimage must match Python hashlib output");
    }

    /**
     * Empty intended_after must serialise as a 4-byte zero length followed by zero bytes — not
     * omitted, not encoded with a sentinel.
     */
    @Test
    void emptyIntendedAfterStillEmitsZeroLengthPrefix() {
        byte[] preimage =
                HashComputer.preimage(
                        EventHash.GENESIS, 0L, new byte[32], ZERO_PKFP, new byte[0], List.of());
        // 32 + 8 + 32 + 32 + 4 (zero ia_len) + 4 (zero payload_len) = 112 bytes.
        assertEquals(112, preimage.length);
        ByteBuffer view = ByteBuffer.wrap(preimage).order(ByteOrder.BIG_ENDIAN);
        view.position(104);
        assertEquals(0, view.getInt(), "intended_after_byte_len must be 0 for empty list");
        assertEquals(0, view.getInt(), "payload_byte_len must be 0 for empty payload");
    }

    /** Different producer key fingerprints must produce different hashes. */
    @Test
    void differentProducerKeyFingerprintsProduceDifferentHashes() {
        EventHash hashFromKeyA =
                HashComputer.computeHash(
                        EventHash.GENESIS,
                        1L,
                        new byte[32],
                        filled(32, 0x33),
                        "x".getBytes(),
                        List.of());
        EventHash hashFromKeyB =
                HashComputer.computeHash(
                        EventHash.GENESIS,
                        1L,
                        new byte[32],
                        filled(32, 0x44),
                        "x".getBytes(),
                        List.of());
        assertNotEquals(
                hashFromKeyA,
                hashFromKeyB,
                "events from different producer keys must hash differently");
    }

    /** Producer-key-fingerprint of wrong length must be rejected by the preimage builder. */
    @Test
    void rejectsInvalidProducerKeyFingerprintLength() {
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () ->
                        HashComputer.preimage(
                                EventHash.GENESIS,
                                0L,
                                new byte[32],
                                new byte[31], // wrong length
                                new byte[0],
                                List.of()));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () ->
                        HashComputer.preimage(
                                EventHash.GENESIS,
                                0L,
                                new byte[32],
                                new byte[33], // wrong length
                                new byte[0],
                                List.of()));
    }
}
