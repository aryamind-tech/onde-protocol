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
package io.onde.protocol.codec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.MultiPartyMode;
import io.onde.protocol.event.OndeEvent;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class MultiPartyEventCodecTest {

    private static byte[] filled(int len, int v) {
        byte[] b = new byte[len];
        Arrays.fill(b, (byte) v);
        return b;
    }

    /** D43.5 byte-identity: a single-party event encoded via OndeEventCodec is byte-identical. */
    @Test
    void singlePartyByteIdentityViaLegacyCodec() {
        byte[] schema = filled(32, 0x22);
        byte[] pkfp = filled(32, 0x33);
        byte[] sig = "primary-sig-bytes".getBytes();
        byte[] payload = "x".getBytes();
        EventHash hash =
                HashComputer.computeHash(
                        EventHash.GENESIS, 1L, schema, pkfp, payload, List.of());
        OndeEvent ev =
                new OndeEvent(
                        hash,
                        EventHash.GENESIS,
                        1L,
                        schema,
                        pkfp,
                        payload,
                        sig,
                        List.of());
        byte[] legacy = OndeEventCodec.encode(ev);
        OndeEvent decoded = OndeEventCodec.decode(legacy);
        assertEquals(ev, decoded);
        assertEquals(MultiPartyMode.NONE, decoded.multiPartyMode());
        assertEquals(1, decoded.signatures().size());
        assertArrayEquals(sig, decoded.signatures().get(0));
    }

    @Test
    void requiredAllRoundTrip() {
        byte[] schema = filled(32, 0x22);
        byte[] primary = filled(32, 0x33);
        byte[] co1 = filled(32, 0x44);
        byte[] co2 = filled(32, 0x55);
        byte[] sigPrimary = "sig-A".getBytes();
        byte[] sigCo1 = "sig-B".getBytes();
        byte[] sigCo2 = "sig-C".getBytes();
        byte[] payload = "data".getBytes();
        List<byte[]> additional = List.of(co1, co2);
        EventHash hash =
                HashComputer.computeHashMultiParty(
                        EventHash.GENESIS,
                        42L,
                        schema,
                        primary,
                        MultiPartyMode.REQUIRED_ALL,
                        additional,
                        0,
                        payload,
                        List.of());
        OndeEvent ev =
                new OndeEvent(
                        hash,
                        EventHash.GENESIS,
                        42L,
                        schema,
                        primary,
                        payload,
                        sigPrimary,
                        List.of(),
                        MultiPartyMode.REQUIRED_ALL,
                        additional,
                        List.of(sigPrimary, sigCo1, sigCo2),
                        0);

        byte[] encoded = MultiPartyEventCodec.encode(ev);
        OndeEvent decoded = MultiPartyEventCodec.decode(encoded);
        assertEquals(ev, decoded);
        assertEquals(MultiPartyMode.REQUIRED_ALL, decoded.multiPartyMode());
        assertEquals(2, decoded.additionalSigners().size());
        assertEquals(3, decoded.signatures().size());
        assertArrayEquals(sigPrimary, decoded.signatures().get(0));
        assertArrayEquals(sigCo1, decoded.signatures().get(1));
        assertArrayEquals(sigCo2, decoded.signatures().get(2));
    }

    @Test
    void thresholdRoundTrip() {
        byte[] schema = filled(32, 0x22);
        byte[] primary = filled(32, 0x33);
        byte[] s2 = filled(32, 0x44);
        byte[] s3 = filled(32, 0x55);
        byte[] s4 = filled(32, 0x66);
        byte[] s5 = filled(32, 0x77);
        byte[] sigA = "sig-A".getBytes();
        byte[] sigB = "sig-B".getBytes();
        byte[] sigC = "sig-C".getBytes();
        byte[] payload = new byte[0];
        List<byte[]> additional = List.of(s2, s3, s4, s5);
        EventHash hash =
                HashComputer.computeHashMultiParty(
                        EventHash.GENESIS,
                        7L,
                        schema,
                        primary,
                        MultiPartyMode.THRESHOLD,
                        additional,
                        3,
                        payload,
                        List.of());
        // 3 signatures present (primary + s2 + s3); s4, s5 didn't sign.
        OndeEvent ev =
                new OndeEvent(
                        hash,
                        EventHash.GENESIS,
                        7L,
                        schema,
                        primary,
                        payload,
                        sigA,
                        List.of(),
                        MultiPartyMode.THRESHOLD,
                        additional,
                        List.of(sigA, sigB, sigC),
                        3);
        byte[] encoded = MultiPartyEventCodec.encode(ev);
        OndeEvent decoded = MultiPartyEventCodec.decode(encoded);
        assertEquals(ev, decoded);
        assertEquals(MultiPartyMode.THRESHOLD, decoded.multiPartyMode());
        assertEquals(3, decoded.thresholdRequired());
        assertEquals(4, decoded.additionalSigners().size());
        assertEquals(3, decoded.signatures().size());
    }

    @Test
    void rejectsSinglePartyEncoding() {
        byte[] schema = filled(32, 0x22);
        byte[] pkfp = filled(32, 0x33);
        byte[] sig = "x".getBytes();
        byte[] payload = "x".getBytes();
        EventHash hash =
                HashComputer.computeHash(
                        EventHash.GENESIS, 1L, schema, pkfp, payload, List.of());
        OndeEvent ev =
                new OndeEvent(
                        hash, EventHash.GENESIS, 1L, schema, pkfp, payload, sig, List.of());
        assertThrows(IllegalArgumentException.class, () -> MultiPartyEventCodec.encode(ev));
    }
}
