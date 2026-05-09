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

import io.onde.protocol.lifecycle.proto.AggregationPartial;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class AggregationPartialCodecTest {

    private static final byte[] HASH_A = repeated((byte) 0x11);
    private static final byte[] HASH_B = repeated((byte) 0x22);

    @Test
    void encodeAndDecodeRoundTrip() {
        byte[] state = "intermediate".getBytes(StandardCharsets.UTF_8);
        byte[] encoded =
                AggregationPartialCodec.encode(
                        "order-123",
                        HASH_A,
                        List.of(
                                "fraud-service/checks".getBytes(StandardCharsets.UTF_8),
                                "payment-service/starts".getBytes(StandardCharsets.UTF_8)),
                        state);
        Optional<AggregationPartial> decoded = AggregationPartialCodec.tryDecode(encoded);
        assertThat(decoded).isPresent();
        AggregationPartial p = decoded.get();
        assertThat(p.getAggregationId()).isEqualTo("order-123");
        assertThat(p.getReceivedHash().toByteArray()).containsExactly(HASH_A);
        assertThat(p.getWaitingForCount()).isEqualTo(2);
        assertThat(p.getWaitingFor(0).toStringUtf8()).isEqualTo("fraud-service/checks");
        assertThat(p.getWaitingFor(1).toStringUtf8()).isEqualTo("payment-service/starts");
        assertThat(p.getPartialState().toByteArray()).containsExactly(state);
    }

    /**
     * Determinism is mandatory per D44.5 — recovery from chain replay re-derives the same
     * AggregationPartial bytes that were originally emitted. Two encodes of identical input MUST
     * produce identical output bytes.
     */
    @Test
    void encodeIsDeterministic() {
        byte[] first =
                AggregationPartialCodec.encode(
                        "order-42",
                        HASH_A,
                        List.of(
                                "input-1".getBytes(StandardCharsets.UTF_8),
                                "input-2".getBytes(StandardCharsets.UTF_8)),
                        "state".getBytes(StandardCharsets.UTF_8));
        byte[] second =
                AggregationPartialCodec.encode(
                        "order-42",
                        HASH_A,
                        List.of(
                                "input-1".getBytes(StandardCharsets.UTF_8),
                                "input-2".getBytes(StandardCharsets.UTF_8)),
                        "state".getBytes(StandardCharsets.UTF_8));
        assertThat(first).isEqualTo(second);
    }

    @Test
    void emptyWaitingForAndStateRoundTrip() {
        byte[] encoded = AggregationPartialCodec.encode("a", HASH_B, List.of(), new byte[0]);
        AggregationPartial p = AggregationPartialCodec.tryDecode(encoded).orElseThrow();
        assertThat(p.getWaitingForCount()).isZero();
        assertThat(p.getPartialState().size()).isZero();
    }

    @Test
    void rejectsEmptyAggregationId() {
        assertThatThrownBy(() -> AggregationPartialCodec.encode("", HASH_A, List.of(), new byte[0]))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("aggregationId");
    }

    @Test
    void rejectsAggregationIdOverLimit() {
        String tooLong = "x".repeat(AggregationPartialCodec.MAX_AGGREGATION_ID_BYTES + 1);
        assertThatThrownBy(
                        () ->
                                AggregationPartialCodec.encode(
                                        tooLong, HASH_A, List.of(), new byte[0]))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("aggregationId");
    }

    @Test
    void rejectsWrongLengthReceivedHash() {
        assertThatThrownBy(
                        () ->
                                AggregationPartialCodec.encode(
                                        "ok", new byte[16], List.of(), new byte[0]))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("receivedHash");
    }

    @Test
    void rejectsTooManyWaitingForEntries() {
        java.util.List<byte[]> tooMany =
                new java.util.ArrayList<>(AggregationPartialCodec.MAX_WAITING_FOR_ENTRIES + 1);
        for (int i = 0; i <= AggregationPartialCodec.MAX_WAITING_FOR_ENTRIES; i++) {
            tooMany.add(("x" + i).getBytes(StandardCharsets.UTF_8));
        }
        assertThatThrownBy(() -> AggregationPartialCodec.encode("ok", HASH_A, tooMany, new byte[0]))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("waitingFor");
    }

    @Test
    void rejectsOversizedPartialState() {
        byte[] huge = new byte[AggregationPartialCodec.MAX_PARTIAL_STATE_BYTES + 1];
        assertThatThrownBy(() -> AggregationPartialCodec.encode("ok", HASH_A, List.of(), huge))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("partialState");
    }

    @Test
    void tryDecodeReturnsEmptyOnGarbage() {
        // Bytes that violate proto wire format (invalid varint header) — parseFrom throws
        // InvalidProtocolBufferException, which tryDecode catches and returns empty.
        byte[] garbage = {(byte) 0xFF, (byte) 0xFE, (byte) 0xFD, 0x00, 0x01};
        Optional<AggregationPartial> decoded = AggregationPartialCodec.tryDecode(garbage);
        assertThat(decoded).isEmpty();
    }

    @Test
    void schemaHashConstantIsThirtyTwoBytes() {
        assertThat(LifecycleSchemaHashes.AGGREGATION_PARTIAL).hasSize(32);
        assertThat(LifecycleSchemaHashes.AGGREGATION_PARTIAL)
                .as("AGGREGATION_PARTIAL schema_hash must differ from SEGMENT_ROTATION")
                .isNotEqualTo(LifecycleSchemaHashes.SEGMENT_ROTATION);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
