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
import io.onde.protocol.lifecycle.proto.IndexEntry;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;

/**
 * Encode / decode the {@link IndexEntry} bytes carried inside an OndeEvent's payload field for
 * events on a producer's reserved {@code index/{producer_id}} chain (D45.3, prompt 09.09). Wraps
 * the proto with bounds checking matching the RocksDB key-encoding contract (D45.1).
 *
 * <h2>Type discriminator</h2>
 *
 * <p>Index-entry events are identified by their {@code schema_hash} matching {@link
 * LifecycleSchemaHashes#INDEX_ENTRY}, NOT by a magic prefix on the payload. This mirrors the {@code
 * SegmentRotation} (D43) and {@code AggregationPartial} (D44.5) encodings; the schema-hash-only
 * discriminator is sufficient because lifecycle events are not commingled with arbitrary
 * application payloads on the same chain.
 *
 * <h2>Bounds</h2>
 *
 * <ul>
 *   <li>{@code primary_event_hash}: exactly 32 bytes (SHA-256 of the primary event).
 *   <li>{@code event_type}: 0..{@link #MAX_EVENT_TYPE_BYTES} UTF-8 bytes. Empty allowed (some
 *       producers don't classify by type — those events are queryable by sequence and schema only
 *       via {@code cf_seq} and {@code cf_schema}).
 *   <li>{@code schema_hash}: 0 or 32 bytes. Empty (zero-length) is the valid encoding for events
 *       that don't carry a schema; non-empty must be exactly 32 bytes.
 * </ul>
 */
public final class IndexEntryCodec {

    /**
     * Maximum {@code event_type} length in UTF-8 bytes. Bounded so the cf_type_time key encoding
     * (2-byte BE length prefix) always fits in a uint16.
     */
    public static final int MAX_EVENT_TYPE_BYTES = 256;

    private IndexEntryCodec() {
        // utility class — not instantiable
    }

    /**
     * Encode an {@link IndexEntry} to canonical proto bytes. Reproducible: the same input always
     * produces the same output bytes (protobuf-3 deterministic serialization). Required for D45.5
     * chain-replay rebuild — the deriver and this codec must agree on output bytes.
     *
     * @param primaryEventHash 32-byte SHA-256 of the primary event being indexed
     * @param eventType domain identifier; may be empty
     * @param hlc HLC of the primary event
     * @param producerSeq 0-based per-producer sequence number
     * @param schemaHash 32-byte schema fingerprint, or empty bytes if no schema
     */
    public static byte[] encode(
            byte[] primaryEventHash,
            String eventType,
            long hlc,
            long producerSeq,
            byte[] schemaHash) {
        return build(primaryEventHash, eventType, hlc, producerSeq, schemaHash).toByteArray();
    }

    /** Build the {@link IndexEntry} proto with the same validation as {@link #encode}. */
    public static IndexEntry build(
            byte[] primaryEventHash,
            String eventType,
            long hlc,
            long producerSeq,
            byte[] schemaHash) {
        Objects.requireNonNull(primaryEventHash, "primaryEventHash");
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(schemaHash, "schemaHash");
        if (primaryEventHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "primaryEventHash must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + primaryEventHash.length);
        }
        int typeBytes = eventType.getBytes(StandardCharsets.UTF_8).length;
        if (typeBytes > MAX_EVENT_TYPE_BYTES) {
            throw new IllegalArgumentException(
                    "eventType exceeds " + MAX_EVENT_TYPE_BYTES + " UTF-8 bytes: " + typeBytes);
        }
        if (schemaHash.length != 0 && schemaHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "schemaHash must be empty or "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + schemaHash.length);
        }
        return IndexEntry.newBuilder()
                .setPrimaryEventHash(ByteString.copyFrom(primaryEventHash))
                .setEventType(eventType)
                .setHlc(hlc)
                .setProducerSeq(producerSeq)
                .setSchemaHash(ByteString.copyFrom(schemaHash))
                .build();
    }

    /**
     * Decode payload bytes back into the {@link IndexEntry} protobuf, or empty if the bytes do not
     * parse cleanly. Caller is responsible for verifying the parent OndeEvent's {@code schema_hash}
     * equals {@link LifecycleSchemaHashes#INDEX_ENTRY} before invoking — this codec does not
     * perform that check.
     */
    public static Optional<IndexEntry> tryDecode(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        try {
            return Optional.of(IndexEntry.parseFrom(payload));
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }
}
