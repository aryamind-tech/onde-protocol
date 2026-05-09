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

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.lifecycle.proto.AggregationPartial;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Encode / decode the {@link AggregationPartial} bytes carried inside an OndeEvent's payload field
 * for events on an aggregator's chain (D44.5, prompt 09.08). Wraps the proto with bounds checking
 * and the canonical encoding rules required for cross-implementation reproducibility.
 *
 * <h2>Type discriminator</h2>
 *
 * <p>Aggregation-partial events are identified by their {@code schema_hash} matching {@link
 * LifecycleSchemaHashes#AGGREGATION_PARTIAL}, NOT by a magic prefix on the payload. This mirrors
 * the {@code SegmentRotation} encoding (D43); the schema-hash-only discriminator is sufficient
 * because lifecycle events are not commingled with arbitrary application payloads on the same
 * chain.
 *
 * <h2>Bounds</h2>
 *
 * <p>Bounded inputs match the framework's recovery story: an aggregator restarting reads its own
 * log of {@code AggregationPartial} events and reconstructs in-progress joins. Unbounded fields
 * would let a single malicious or buggy partial event balloon recovery memory.
 *
 * <ul>
 *   <li>{@code aggregation_id}: non-empty, ≤ 256 UTF-8 bytes.
 *   <li>{@code received_hash}: exactly 32 bytes (SHA-256 of the input event).
 *   <li>{@code waiting_for}: 0..256 entries; each entry ≤ 256 UTF-8 bytes (typically input log
 *       names or correlation tokens).
 *   <li>{@code partial_state}: 0..{@link #MAX_PARTIAL_STATE_BYTES} bytes; framework-uninterpreted.
 * </ul>
 */
public final class AggregationPartialCodec {

    /** Maximum size of {@code aggregation_id} in UTF-8 bytes. */
    public static final int MAX_AGGREGATION_ID_BYTES = 256;

    /** Maximum entries in {@code waiting_for}. */
    public static final int MAX_WAITING_FOR_ENTRIES = 256;

    /** Maximum size per {@code waiting_for} entry in raw bytes. */
    public static final int MAX_WAITING_FOR_ENTRY_BYTES = 256;

    /**
     * Maximum size of {@code partial_state} in bytes. 1 MiB matches {@code OndeEvent} payload caps.
     */
    public static final int MAX_PARTIAL_STATE_BYTES = 1024 * 1024;

    private AggregationPartialCodec() {
        // utility class — not instantiable
    }

    /**
     * Encode an {@link AggregationPartial} to canonical proto bytes. Reproducible: the same input
     * always produces the same output bytes (protobuf-3 deterministic serialization).
     *
     * @param aggregationId join correlation id (e.g. orderId); non-empty, UTF-8 ≤ 256 bytes
     * @param receivedHash 32-byte chain hash of the just-received input event
     * @param waitingFor remaining input identifiers/correlation tokens; ≤ 256 entries each ≤ 256 B
     * @param partialState opaque application state; framework does not interpret; ≤ 1 MiB
     */
    public static byte[] encode(
            String aggregationId,
            byte[] receivedHash,
            List<byte[]> waitingFor,
            byte[] partialState) {
        return build(aggregationId, receivedHash, waitingFor, partialState).toByteArray();
    }

    /** Build the {@link AggregationPartial} proto with the same validation as {@link #encode}. */
    public static AggregationPartial build(
            String aggregationId,
            byte[] receivedHash,
            List<byte[]> waitingFor,
            byte[] partialState) {
        Objects.requireNonNull(aggregationId, "aggregationId");
        Objects.requireNonNull(receivedHash, "receivedHash");
        Objects.requireNonNull(waitingFor, "waitingFor");
        Objects.requireNonNull(partialState, "partialState");
        if (aggregationId.isEmpty()) {
            throw new IllegalArgumentException("aggregationId must not be empty");
        }
        int idBytes = aggregationId.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        if (idBytes > MAX_AGGREGATION_ID_BYTES) {
            throw new IllegalArgumentException(
                    "aggregationId exceeds "
                            + MAX_AGGREGATION_ID_BYTES
                            + " UTF-8 bytes: "
                            + idBytes);
        }
        if (receivedHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "receivedHash must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + receivedHash.length);
        }
        if (waitingFor.size() > MAX_WAITING_FOR_ENTRIES) {
            throw new IllegalArgumentException(
                    "waitingFor exceeds maximum of "
                            + MAX_WAITING_FOR_ENTRIES
                            + " entries: "
                            + waitingFor.size());
        }
        for (int i = 0; i < waitingFor.size(); i++) {
            byte[] entry = waitingFor.get(i);
            Objects.requireNonNull(entry, "waitingFor[" + i + "]");
            if (entry.length > MAX_WAITING_FOR_ENTRY_BYTES) {
                throw new IllegalArgumentException(
                        "waitingFor["
                                + i
                                + "] exceeds maximum of "
                                + MAX_WAITING_FOR_ENTRY_BYTES
                                + " bytes: "
                                + entry.length);
            }
        }
        if (partialState.length > MAX_PARTIAL_STATE_BYTES) {
            throw new IllegalArgumentException(
                    "partialState exceeds maximum of "
                            + MAX_PARTIAL_STATE_BYTES
                            + " bytes: "
                            + partialState.length);
        }

        AggregationPartial.Builder builder =
                AggregationPartial.newBuilder()
                        .setAggregationId(aggregationId)
                        .setReceivedHash(ByteString.copyFrom(receivedHash))
                        .setPartialState(ByteString.copyFrom(partialState));
        for (byte[] entry : waitingFor) {
            builder.addWaitingFor(ByteString.copyFrom(entry));
        }
        return builder.build();
    }

    /**
     * Decode payload bytes back into the {@link AggregationPartial} protobuf, or empty if the bytes
     * do not parse cleanly. Caller is responsible for verifying the parent OndeEvent's {@code
     * schema_hash} equals {@link LifecycleSchemaHashes#AGGREGATION_PARTIAL} before invoking — this
     * codec does not perform that check.
     */
    public static Optional<AggregationPartial> tryDecode(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        try {
            return Optional.of(AggregationPartial.parseFrom(payload));
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }
}
