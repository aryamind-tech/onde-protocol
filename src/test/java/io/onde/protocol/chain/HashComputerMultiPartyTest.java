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
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.MultiPartyMode;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Tests for {@link HashComputer#preimageMultiParty} and the multi-party preimage extension
 * (D49.3). Critical invariant: D43.5 byte-identity — for {@link MultiPartyMode#NONE} the
 * preimage MUST be byte-identical to the v3.0.7 single-party preimage.
 */
class HashComputerMultiPartyTest {

    private static byte[] filled(int len, int value) {
        byte[] b = new byte[len];
        Arrays.fill(b, (byte) value);
        return b;
    }

    /**
     * D43.5 BYTE-IDENTITY: {@link MultiPartyMode#NONE} via the multi-party API MUST produce
     * byte-identical preimage to the v3.0.7 single-party {@link HashComputer#preimage}. This
     * is the load-bearing assertion that lets every existing single-signed event continue to
     * verify byte-identical post-D49.
     */
    @Test
    void multiPartyNoneIsByteIdenticalToLegacyPreimage() {
        EventHash parent = new EventHash(filled(32, 0x11));
        long hlc = 0xCAFEBABEDEADBEEFL;
        byte[] schema = filled(32, 0x22);
        byte[] pkfp = filled(32, 0x33);
        byte[] payload = "payload-bytes".getBytes();
        List<EventHash> ia =
                List.of(new EventHash(filled(32, 0xAA)), new EventHash(filled(32, 0xBB)));

        byte[] legacy = HashComputer.preimage(parent, hlc, schema, pkfp, payload, ia);
        byte[] mp =
                HashComputer.preimageMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.NONE,
                        List.of(),
                        0,
                        payload,
                        ia);

        assertArrayEquals(
                legacy,
                mp,
                "D43.5: MultiPartyMode.NONE preimage MUST equal legacy single-party preimage byte-for-byte");
        assertEquals(
                HashComputer.computeHash(parent, hlc, schema, pkfp, payload, ia),
                HashComputer.computeHashMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.NONE,
                        List.of(),
                        0,
                        payload,
                        ia),
                "computeHashMultiParty(NONE,...) MUST equal computeHash(...)");
    }

    /** REQUIRED_ALL preimage adds: 1 indicator byte + 4 count + N*32 fingerprints. */
    @Test
    void requiredAllPreimageHasCorrectMultiPartyBlock() {
        EventHash parent = EventHash.GENESIS;
        long hlc = 1L;
        byte[] schema = new byte[32];
        byte[] pkfp = filled(32, 0x33);
        byte[] coSigner1 = filled(32, 0x44);
        byte[] coSigner2 = filled(32, 0x55);
        byte[] payload = "x".getBytes();

        byte[] mp =
                HashComputer.preimageMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.REQUIRED_ALL,
                        List.of(coSigner1, coSigner2),
                        0,
                        payload,
                        List.of());

        // Layout offsets:
        //   [0,32) parent | [32,40) hlc | [40,72) schema | [72,104) pkfp
        //   [104] indicator (0x01)
        //   [105,109) additional_signers_count (2)
        //   [109,141) coSigner1
        //   [141,173) coSigner2
        //   [173,177) intended_after_byte_len (0)
        //   [177,181) payload_byte_len (1)
        //   [181,182) payload "x"
        int expectedLen =
                32 + 8 + 32 + 32 // base
                        + 1 + 4 + 64 // multi-party block
                        + 4 + 0 // intended_after
                        + 4 + 1; // payload
        assertEquals(182, expectedLen, "len math sanity");
        assertEquals(expectedLen, mp.length);

        ByteBuffer view = ByteBuffer.wrap(mp).order(ByteOrder.BIG_ENDIAN);
        view.position(104);
        assertEquals((byte) 0x01, view.get(), "multi_party_indicator @ 104 = 0x01 (REQUIRED_ALL)");
        assertEquals(2, view.getInt(), "additional_signers_count @ 105");
        byte[] s1 = new byte[32];
        view.get(s1);
        assertArrayEquals(coSigner1, s1, "additional_signers[0] @ 109");
        byte[] s2 = new byte[32];
        view.get(s2);
        assertArrayEquals(coSigner2, s2, "additional_signers[1] @ 141");
        assertEquals(0, view.getInt(), "intended_after_byte_len");
        assertEquals(1, view.getInt(), "payload_byte_len");
        byte[] p = new byte[1];
        view.get(p);
        assertEquals('x', p[0]);
        assertEquals(0, view.remaining());
    }

    /** THRESHOLD preimage adds the same as REQUIRED_ALL plus a 4-byte threshold_required suffix. */
    @Test
    void thresholdPreimageHasThresholdBytes() {
        EventHash parent = EventHash.GENESIS;
        long hlc = 1L;
        byte[] schema = new byte[32];
        byte[] pkfp = filled(32, 0x33);
        byte[] s1 = filled(32, 0x44);
        byte[] s2 = filled(32, 0x55);
        byte[] s3 = filled(32, 0x66);
        byte[] s4 = filled(32, 0x77);
        byte[] payload = new byte[0];

        byte[] mp =
                HashComputer.preimageMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.THRESHOLD,
                        List.of(s1, s2, s3, s4),
                        3,
                        payload,
                        List.of());

        int expectedLen =
                32 + 8 + 32 + 32 // base
                        + 1 + 4 + 128 // multi-party block (4 additional × 32)
                        + 4 // threshold_required
                        + 4 // intended_after_byte_len (0)
                        + 4; // payload_byte_len (0)
        assertEquals(expectedLen, mp.length);

        ByteBuffer view = ByteBuffer.wrap(mp).order(ByteOrder.BIG_ENDIAN);
        view.position(104);
        assertEquals((byte) 0x02, view.get(), "indicator = 0x02 (THRESHOLD)");
        assertEquals(4, view.getInt(), "additional_signers_count = 4");
        view.position(109 + 4 * 32);
        assertEquals(3, view.getInt(), "threshold_required = 3");
    }

    /** Different signers => different hashes. */
    @Test
    void differentSignerSetsProduceDifferentHashes() {
        EventHash parent = EventHash.GENESIS;
        long hlc = 1L;
        byte[] schema = new byte[32];
        byte[] pkfp = filled(32, 0x33);
        byte[] payload = "x".getBytes();

        EventHash hashAB =
                HashComputer.computeHashMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.REQUIRED_ALL,
                        List.of(filled(32, 0x44), filled(32, 0x55)),
                        0,
                        payload,
                        List.of());
        EventHash hashAC =
                HashComputer.computeHashMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.REQUIRED_ALL,
                        List.of(filled(32, 0x44), filled(32, 0x66)),
                        0,
                        payload,
                        List.of());
        EventHash hashBA =
                HashComputer.computeHashMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.REQUIRED_ALL,
                        List.of(filled(32, 0x55), filled(32, 0x44)),
                        0,
                        payload,
                        List.of());
        assertNotEquals(hashAB, hashAC, "different signer set => different hash");
        assertNotEquals(hashAB, hashBA, "signer order is part of preimage");
    }

    /** REQUIRED_ALL vs THRESHOLD over the same signer set produce different hashes. */
    @Test
    void modeIsPartOfHash() {
        EventHash parent = EventHash.GENESIS;
        long hlc = 1L;
        byte[] schema = new byte[32];
        byte[] pkfp = filled(32, 0x33);
        byte[] payload = "x".getBytes();
        List<byte[]> signers = List.of(filled(32, 0x44), filled(32, 0x55));

        EventHash all =
                HashComputer.computeHashMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.REQUIRED_ALL,
                        signers,
                        0,
                        payload,
                        List.of());
        EventHash thr =
                HashComputer.computeHashMultiParty(
                        parent,
                        hlc,
                        schema,
                        pkfp,
                        MultiPartyMode.THRESHOLD,
                        signers,
                        2,
                        payload,
                        List.of());
        assertNotEquals(all, thr, "mode byte changes hash");
    }

    @Test
    void rejectsBadThreshold() {
        EventHash parent = EventHash.GENESIS;
        byte[] schema = new byte[32];
        byte[] pkfp = filled(32, 0x33);
        List<byte[]> signers = List.of(filled(32, 0x44));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        HashComputer.preimageMultiParty(
                                parent,
                                0L,
                                schema,
                                pkfp,
                                MultiPartyMode.THRESHOLD,
                                signers,
                                0, // < 1
                                new byte[0],
                                List.of()));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        HashComputer.preimageMultiParty(
                                parent,
                                0L,
                                schema,
                                pkfp,
                                MultiPartyMode.THRESHOLD,
                                signers,
                                3, // > totalSigners (2)
                                new byte[0],
                                List.of()));
    }

    @Test
    void rejectsEmptyAdditionalSignersForMultiMode() {
        EventHash parent = EventHash.GENESIS;
        byte[] schema = new byte[32];
        byte[] pkfp = filled(32, 0x33);
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        HashComputer.preimageMultiParty(
                                parent,
                                0L,
                                schema,
                                pkfp,
                                MultiPartyMode.REQUIRED_ALL,
                                List.of(),
                                0,
                                new byte[0],
                                List.of()));
    }

    @Test
    void noneRejectsNonEmptyAdditionalSigners() {
        EventHash parent = EventHash.GENESIS;
        byte[] schema = new byte[32];
        byte[] pkfp = filled(32, 0x33);
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        HashComputer.preimageMultiParty(
                                parent,
                                0L,
                                schema,
                                pkfp,
                                MultiPartyMode.NONE,
                                List.of(filled(32, 0x44)),
                                0,
                                new byte[0],
                                List.of()));
    }
}
