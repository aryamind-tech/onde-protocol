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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class EventHashTest {

    @Test
    void genesisIsAllZeros() {
        byte[] zero = new byte[EventHash.LENGTH];
        assertArrayEquals(zero, EventHash.GENESIS.toByteArray());
        assertEquals(
                "0000000000000000000000000000000000000000000000000000000000000000",
                EventHash.GENESIS.toHex());
    }

    @Test
    void rejectsWrongLengthInput() {
        assertThrows(IllegalArgumentException.class, () -> new EventHash(new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> new EventHash(new byte[33]));
        assertThrows(NullPointerException.class, () -> new EventHash(null));
    }

    @Test
    void defensiveCopyOnConstructAndAccess() {
        byte[] mutable = new byte[EventHash.LENGTH];
        mutable[0] = 0x42;
        EventHash hash = new EventHash(mutable);
        // mutate after construct — must not affect the hash
        mutable[0] = 0x00;
        assertEquals(0x42, hash.toByteArray()[0]);
        // mutate the returned copy — must not affect the hash either
        byte[] copy = hash.toByteArray();
        copy[0] = 0x00;
        assertEquals(0x42, hash.toByteArray()[0]);
        assertNotSame(hash.toByteArray(), hash.toByteArray());
    }

    @Test
    void equalsAndHashCodeUseContent() {
        byte[] a = new byte[EventHash.LENGTH];
        byte[] b = new byte[EventHash.LENGTH];
        a[5] = 1;
        b[5] = 1;
        EventHash h1 = new EventHash(a);
        EventHash h2 = new EventHash(b);
        assertEquals(h1, h2);
        assertEquals(h1.hashCode(), h2.hashCode());

        b[5] = 2;
        EventHash h3 = new EventHash(b);
        assertNotEquals(h1, h3);
    }

    @Test
    void hexRoundTrip() {
        byte[] raw = new byte[EventHash.LENGTH];
        for (int i = 0; i < raw.length; i++) {
            raw[i] = (byte) i;
        }
        EventHash h = new EventHash(raw);
        String hex = h.toHex();
        assertEquals(EventHash.LENGTH * 2, hex.length());
        EventHash parsed = EventHash.fromHex(hex);
        assertEquals(h, parsed);
        // case insensitive
        assertEquals(h, EventHash.fromHex(hex.toUpperCase()));
    }

    @Test
    void fromHexRejectsBadLength() {
        assertThrows(IllegalArgumentException.class, () -> EventHash.fromHex(""));
        assertThrows(IllegalArgumentException.class, () -> EventHash.fromHex("abcd"));
    }
}
