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
package io.onde.protocol.content;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.onde.protocol.event.EventHash;
import org.junit.jupiter.api.Test;

class ContentRefCodecTest {

    private static byte[] hash32(byte fill) {
        byte[] h = new byte[EventHash.LENGTH];
        java.util.Arrays.fill(h, fill);
        return h;
    }

    @Test
    void roundTripPreservesAllFields() {
        ContentRef original =
                new ContentRef(
                        "s3://bucket/key/object.json",
                        hash32((byte) 0x42),
                        12345L,
                        "application/json");

        byte[] encoded = ContentRefCodec.encode(original);
        assertThat(encoded).startsWith(ContentRefCodec.MAGIC);

        ContentRef decoded = ContentRefCodec.decode(encoded);
        assertThat(decoded).isEqualTo(original);
    }

    @Test
    void hasMagicDistinguishesEncodings() {
        ContentRef ref = new ContentRef("file:///tmp/x", hash32((byte) 0x01), 10L, "text/plain");
        assertThat(ContentRefCodec.hasMagic(ContentRefCodec.encode(ref))).isTrue();
        assertThat(ContentRefCodec.hasMagic("not a content ref payload".getBytes())).isFalse();
        assertThat(ContentRefCodec.hasMagic(new byte[] {0x4F, 0x43, 0x52})).isFalse();
        assertThat(ContentRefCodec.hasMagic(null)).isFalse();
    }

    @Test
    void decodeRejectsMissingMagic() {
        assertThatThrownBy(() -> ContentRefCodec.decode(new byte[] {1, 2, 3, 4, 5}))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("magic prefix");
    }

    @Test
    void decodeRejectsTooShortPayload() {
        assertThatThrownBy(() -> ContentRefCodec.decode(new byte[] {0x4F, 0x43}))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("too short");
    }

    @Test
    void schemaHashIsConsistent() {
        byte[] h1 = ContentRefSchema.SCHEMA_HASH;
        byte[] h2 = ContentRefSchema.SCHEMA_HASH;
        assertThat(h1).hasSize(EventHash.LENGTH).isEqualTo(h2);
        assertThat(ContentRefSchema.matches(h1)).isTrue();
        assertThat(ContentRefSchema.matches(hash32((byte) 0x00))).isFalse();
        assertThat(ContentRefSchema.matches(null)).isFalse();
        assertThat(ContentRefSchema.matches(new byte[] {1, 2, 3})).isFalse();
    }

    @Test
    void contentRefRejectsBadInputs() {
        assertThatThrownBy(
                        () -> new ContentRef("no-scheme-here", hash32((byte) 0), 1L, "text/plain"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("scheme");
        assertThatThrownBy(() -> new ContentRef("s3://b/k", new byte[] {1, 2, 3}, 1L, "text/plain"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("contentHash");
        assertThatThrownBy(() -> new ContentRef("s3://b/k", hash32((byte) 0), -1L, "text/plain"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("contentSize");
    }

    @Test
    void ondeContentHashStreamMatchesByteArray() throws Exception {
        byte[] data = "the quick brown fox jumps over the lazy dog".getBytes();
        byte[] viaArray = OndeContent.hash(data);
        byte[] viaStream = OndeContent.hash(new java.io.ByteArrayInputStream(data));
        assertThat(viaStream).isEqualTo(viaArray);
    }
}
