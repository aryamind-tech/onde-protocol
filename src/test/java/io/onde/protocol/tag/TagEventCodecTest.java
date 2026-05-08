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
package io.onde.protocol.tag;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.onde.protocol.event.EventHash;
import io.onde.protocol.tag.proto.TagEvent;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class TagEventCodecTest {

    private static byte[] hash32(byte fill) {
        byte[] out = new byte[EventHash.LENGTH];
        java.util.Arrays.fill(out, fill);
        return out;
    }

    @Test
    @DisplayName("encode/tryDecode round-trip preserves all fields")
    void roundTrip() {
        byte[] payload =
                TagEventCodec.encode(
                        "year-end-2025",
                        "payments",
                        hash32((byte) 0xA3),
                        "fiscal year-end snapshot",
                        hash32((byte) 0xCD));

        assertThat(payload[0]).isEqualTo(TagEventCodec.MAGIC[0]);
        assertThat(TagEventCodec.isTagPayload(payload)).isTrue();

        Optional<TagEvent> decoded = TagEventCodec.tryDecode(payload);
        assertThat(decoded).isPresent();
        TagEvent ev = decoded.get();
        assertThat(ev.getName()).isEqualTo("year-end-2025");
        assertThat(ev.getTargetChain()).isEqualTo("payments");
        assertThat(ev.getTargetHash().toByteArray()).isEqualTo(hash32((byte) 0xA3));
        assertThat(ev.getNote()).isEqualTo("fiscal year-end snapshot");
        assertThat(ev.getSignedBy().toByteArray()).isEqualTo(hash32((byte) 0xCD));
    }

    @Test
    @DisplayName("null note encodes as empty string and round-trips as empty")
    void nullNoteEncodesEmpty() {
        byte[] payload =
                TagEventCodec.encode(
                        "year-end-2025",
                        "payments",
                        hash32((byte) 0xA3),
                        null,
                        hash32((byte) 0xCD));
        TagEvent ev = TagEventCodec.tryDecode(payload).orElseThrow();
        assertThat(ev.getNote()).isEmpty();
    }

    @Test
    @DisplayName("isTagPayload distinguishes magic-prefixed from regular payloads")
    void isTagPayloadOnlyTrueOnMagic() {
        byte[] tagBytes = TagEventCodec.encode("a", "x", hash32((byte) 1), null, hash32((byte) 2));
        assertThat(TagEventCodec.isTagPayload(tagBytes)).isTrue();
        assertThat(TagEventCodec.isTagPayload(new byte[] {0x01, 0x02, 0x03, 0x04})).isFalse();
        assertThat(TagEventCodec.isTagPayload(null)).isFalse();
        assertThat(TagEventCodec.isTagPayload(new byte[] {0x4F})).isFalse();
    }

    @Test
    @DisplayName("encode rejects invalid arguments")
    void encodeValidatesArguments() {
        // Invalid name (delegated to TagName).
        assertThatThrownBy(
                        () ->
                                TagEventCodec.encode(
                                        "bad name", "x", hash32((byte) 1), null, hash32((byte) 2)))
                .isInstanceOf(IllegalArgumentException.class);
        // Empty target chain.
        assertThatThrownBy(
                        () ->
                                TagEventCodec.encode(
                                        "ok", "", hash32((byte) 1), null, hash32((byte) 2)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("targetChain");
        // Wrong-size target hash.
        assertThatThrownBy(
                        () ->
                                TagEventCodec.encode(
                                        "ok", "x", new byte[] {0x01}, null, hash32((byte) 2)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("targetHash");
        // Wrong-size signedBy.
        assertThatThrownBy(
                        () ->
                                TagEventCodec.encode(
                                        "ok", "x", hash32((byte) 1), null, new byte[] {0x02}))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("signedBy");
    }

    @Test
    @DisplayName("note exceeding NOTE_MAX_BYTES is rejected — bounds payload size")
    void noteSizeBounded() {
        String hugeNote = "a".repeat(TagEventCodec.NOTE_MAX_BYTES + 1);
        assertThatThrownBy(
                        () ->
                                TagEventCodec.encode(
                                        "ok", "x", hash32((byte) 1), hugeNote, hash32((byte) 2)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("note");
    }
}
