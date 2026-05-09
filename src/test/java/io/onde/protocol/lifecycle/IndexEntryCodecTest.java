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
package io.onde.protocol.lifecycle;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.onde.protocol.lifecycle.proto.IndexEntry;
import java.util.Arrays;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class IndexEntryCodecTest {

    private static final byte[] PRIMARY_HASH = repeated((byte) 0x42);
    private static final byte[] SCHEMA_HASH = repeated((byte) 0x77);

    @Test
    void encodeAndDecodeRoundTrip() {
        byte[] encoded =
                IndexEntryCodec.encode(PRIMARY_HASH, "payment.processed", 12345L, 99L, SCHEMA_HASH);
        Optional<IndexEntry> decoded = IndexEntryCodec.tryDecode(encoded);
        assertThat(decoded).isPresent();
        IndexEntry e = decoded.get();
        assertThat(e.getPrimaryEventHash().toByteArray()).containsExactly(PRIMARY_HASH);
        assertThat(e.getEventType()).isEqualTo("payment.processed");
        assertThat(e.getHlc()).isEqualTo(12345L);
        assertThat(e.getProducerSeq()).isEqualTo(99L);
        assertThat(e.getSchemaHash().toByteArray()).containsExactly(SCHEMA_HASH);
    }

    /** D45.5 — chain-replay rebuild requires byte-identical encoding for the same input. */
    @Test
    void encodeIsDeterministic() {
        byte[] first = IndexEntryCodec.encode(PRIMARY_HASH, "type", 1L, 2L, SCHEMA_HASH);
        byte[] second = IndexEntryCodec.encode(PRIMARY_HASH, "type", 1L, 2L, SCHEMA_HASH);
        assertThat(first).isEqualTo(second);
    }

    @Test
    void emptyEventTypeAndEmptySchemaHashRoundTrip() {
        byte[] encoded = IndexEntryCodec.encode(PRIMARY_HASH, "", 0L, 0L, new byte[0]);
        IndexEntry e = IndexEntryCodec.tryDecode(encoded).orElseThrow();
        assertThat(e.getEventType()).isEmpty();
        assertThat(e.getSchemaHash().size()).isZero();
    }

    @Test
    void rejectsWrongLengthPrimaryHash() {
        assertThatThrownBy(() -> IndexEntryCodec.encode(new byte[16], "t", 0L, 0L, SCHEMA_HASH))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("primaryEventHash");
    }

    @Test
    void rejectsEventTypeOverLimit() {
        String tooLong = "x".repeat(IndexEntryCodec.MAX_EVENT_TYPE_BYTES + 1);
        assertThatThrownBy(() -> IndexEntryCodec.encode(PRIMARY_HASH, tooLong, 0L, 0L, SCHEMA_HASH))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("eventType");
    }

    @Test
    void rejectsWrongLengthSchemaHash() {
        assertThatThrownBy(() -> IndexEntryCodec.encode(PRIMARY_HASH, "t", 0L, 0L, new byte[16]))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("schemaHash");
    }

    @Test
    void tryDecodeReturnsEmptyOnGarbage() {
        byte[] garbage = {(byte) 0xFF, (byte) 0xFE, (byte) 0xFD, 0x00, 0x01};
        assertThat(IndexEntryCodec.tryDecode(garbage)).isEmpty();
    }

    @Test
    void schemaHashConstantIsThirtyTwoBytesAndDistinct() {
        assertThat(LifecycleSchemaHashes.INDEX_ENTRY).hasSize(32);
        assertThat(LifecycleSchemaHashes.INDEX_ENTRY)
                .as("INDEX_ENTRY schema_hash must differ from SEGMENT_ROTATION")
                .isNotEqualTo(LifecycleSchemaHashes.SEGMENT_ROTATION);
        assertThat(LifecycleSchemaHashes.INDEX_ENTRY)
                .as("INDEX_ENTRY schema_hash must differ from AGGREGATION_PARTIAL")
                .isNotEqualTo(LifecycleSchemaHashes.AGGREGATION_PARTIAL);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
