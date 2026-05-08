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
package io.onde.protocol.compromise;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.onde.protocol.compromise.proto.KeyCompromisedEvent;
import io.onde.protocol.event.EventHash;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class KeyCompromiseEventCodecTest {

    private static byte[] hash32(byte fill) {
        byte[] out = new byte[EventHash.LENGTH];
        java.util.Arrays.fill(out, fill);
        return out;
    }

    @Test
    @DisplayName("encode/tryDecode round-trip preserves all fields")
    void roundTrip() {
        byte[] payload =
                KeyCompromiseEventCodec.encode(
                        hash32((byte) 0xA1), 100L, 200L, hash32((byte) 0xB2), hash32((byte) 0xC3));

        assertThat(payload[0]).isEqualTo(KeyCompromiseEventCodec.MAGIC[0]);
        assertThat(KeyCompromiseEventCodec.isCompromisePayload(payload)).isTrue();

        Optional<KeyCompromisedEvent> decoded = KeyCompromiseEventCodec.tryDecode(payload);
        assertThat(decoded).isPresent();
        KeyCompromisedEvent ev = decoded.get();
        assertThat(ev.getCompromisedKeyFingerprint().toByteArray()).isEqualTo(hash32((byte) 0xA1));
        assertThat(ev.getSuspectedFrom()).isEqualTo(100L);
        assertThat(ev.getSuspectedUntil()).isEqualTo(200L);
        assertThat(ev.getReportedBy().toByteArray()).isEqualTo(hash32((byte) 0xB2));
        assertThat(ev.getReplacementKeyFingerprint().toByteArray()).isEqualTo(hash32((byte) 0xC3));
    }

    @Test
    @DisplayName("isCompromisePayload distinguishes magic-prefixed from regular payloads")
    void magicGuard() {
        byte[] real =
                KeyCompromiseEventCodec.encode(
                        hash32((byte) 1), 0L, 1L, hash32((byte) 2), hash32((byte) 3));
        assertThat(KeyCompromiseEventCodec.isCompromisePayload(real)).isTrue();
        assertThat(KeyCompromiseEventCodec.isCompromisePayload(new byte[] {0x01, 0x02, 0x03, 0x04}))
                .isFalse();
        assertThat(KeyCompromiseEventCodec.isCompromisePayload(null)).isFalse();
        assertThat(KeyCompromiseEventCodec.isCompromisePayload(new byte[] {0x4F})).isFalse();
    }

    @Test
    @DisplayName("zero-length window (from == until) is permitted — single-HLC compromise")
    void zeroLengthWindowAllowed() {
        byte[] payload =
                KeyCompromiseEventCodec.encode(
                        hash32((byte) 1), 555L, 555L, hash32((byte) 2), hash32((byte) 3));
        KeyCompromisedEvent ev = KeyCompromiseEventCodec.tryDecode(payload).orElseThrow();
        assertThat(ev.getSuspectedFrom()).isEqualTo(555L);
        assertThat(ev.getSuspectedUntil()).isEqualTo(555L);
    }

    @Test
    @DisplayName("encode rejects negatively oriented window (from > until)")
    void rejectsBackwardsWindow() {
        assertThatThrownBy(
                        () ->
                                KeyCompromiseEventCodec.encode(
                                        hash32((byte) 1),
                                        200L,
                                        100L,
                                        hash32((byte) 2),
                                        hash32((byte) 3)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContainingAll("suspectedFrom", "suspectedUntil");
    }

    @Test
    @DisplayName("encode rejects replacement key equal to compromised key — anti-pattern")
    void rejectsSelfReplacement() {
        byte[] same = hash32((byte) 0xAA);
        assertThatThrownBy(
                        () ->
                                KeyCompromiseEventCodec.encode(
                                        same, 0L, 1L, hash32((byte) 0xBB), same))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("replacementKeyFingerprint");
    }

    @Test
    @DisplayName("encode rejects wrong-size byte fields")
    void rejectsWrongSize() {
        byte[] short3 = {0x01, 0x02, 0x03};
        // Wrong-size compromised.
        assertThatThrownBy(
                        () ->
                                KeyCompromiseEventCodec.encode(
                                        short3, 0L, 1L, hash32((byte) 1), hash32((byte) 2)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("compromisedKeyFingerprint");
        // Wrong-size reportedBy.
        assertThatThrownBy(
                        () ->
                                KeyCompromiseEventCodec.encode(
                                        hash32((byte) 1), 0L, 1L, short3, hash32((byte) 2)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("reportedBy");
        // Wrong-size replacement.
        assertThatThrownBy(
                        () ->
                                KeyCompromiseEventCodec.encode(
                                        hash32((byte) 1), 0L, 1L, hash32((byte) 2), short3))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("replacementKeyFingerprint");
    }
}
