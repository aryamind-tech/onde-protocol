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

import io.onde.protocol.chain.HashComputer;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.OndeEvent;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;

/**
 * Wire format for persisting an {@link OndeEvent} into an {@link io.onde.store.segment.OndeSegment}
 * record. The format is the canonical hash preimage produced by {@link HashComputer#preimage}, plus
 * a length-prefixed signature, plus the 32-byte event hash:
 *
 * <pre>
 *   preimage_bytes        (variable — see HashComputer)
 *   signature_byte_len    ( 4 bytes, big-endian int)
 *   signature_bytes       (signature_byte_len bytes — DER ECDSA)
 *   event_hash            (32 bytes — SHA-256 of the preimage above)
 * </pre>
 *
 * <p>Storing the hash explicitly lets a downstream verifier (see {@code ChainVerifier}) check each
 * event's identity in one recompute-and-compare step without having to keep a separate index.
 * {@link #decode(byte[])} itself does <strong>not</strong> recompute or verify the hash — that is
 * the verifier's job; the codec only round-trips bytes.
 *
 * <p>Big-endian throughout, matching {@link HashComputer}. Pure stdlib.
 */
public final class OndeEventCodec {

    private static final int INT_BYTES = 4;

    private OndeEventCodec() {}

    /** Serialise an event to its self-contained byte representation. */
    public static byte[] encode(OndeEvent event) {
        Objects.requireNonNull(event, "event");
        byte[] preimage =
                HashComputer.preimage(
                        event.parentHash(),
                        event.hlc(),
                        event.schemaHash(),
                        event.producerKeyFingerprint(),
                        event.payload(),
                        event.intendedAfter());
        byte[] signature = event.producerSignature();
        byte[] hashBytes = event.hash().toByteArray();

        ByteBuffer buf =
                ByteBuffer.allocate(
                        preimage.length + INT_BYTES + signature.length + EventHash.LENGTH);
        buf.order(ByteOrder.BIG_ENDIAN);
        buf.put(preimage);
        buf.putInt(signature.length);
        buf.put(signature);
        buf.put(hashBytes);
        return buf.array();
    }

    /** Inverse of {@link #encode(OndeEvent)}. */
    public static OndeEvent decode(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        ByteBuffer buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN);

        byte[] parent = readBytes(buf, EventHash.LENGTH);
        long hlc = buf.getLong();
        byte[] schema = readBytes(buf, EventHash.LENGTH);
        byte[] producerKeyFingerprint =
                readBytes(buf, HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH);
        int intendedBytes = buf.getInt();
        if (intendedBytes < 0 || intendedBytes % EventHash.LENGTH != 0) {
            throw new IllegalArgumentException("Invalid intended_after_byte_len " + intendedBytes);
        }
        int intendedCount = intendedBytes / EventHash.LENGTH;
        List<EventHash> intendedAfter = new ArrayList<>(intendedCount);
        for (int i = 0; i < intendedCount; i++) {
            intendedAfter.add(new EventHash(readBytes(buf, EventHash.LENGTH)));
        }
        int payloadLen = buf.getInt();
        if (payloadLen < 0) {
            throw new IllegalArgumentException("Negative payload length: " + payloadLen);
        }
        byte[] payload = readBytes(buf, payloadLen);
        int sigLen = buf.getInt();
        if (sigLen < 0) {
            throw new IllegalArgumentException("Negative signature length: " + sigLen);
        }
        byte[] signature = readBytes(buf, sigLen);
        byte[] hashBytes = readBytes(buf, EventHash.LENGTH);

        return new OndeEvent(
                new EventHash(hashBytes),
                new EventHash(parent),
                hlc,
                schema,
                producerKeyFingerprint,
                payload,
                signature,
                intendedAfter);
    }

    /**
     * Decode an iterator of raw segment records into an iterator of {@link OndeEvent}. The
     * segment-aware overloads previously offered here ({@code events(OndeSegment)}, {@code
     * events(SegmentManager)}) lived in {@code onde-core} alongside the segment classes; after the
     * protocol/store split, segment I/O is server territory ({@code onde-store}). Call sites now
     * pass {@code segment.records()} or {@code manager.records()} directly.
     */
    public static Iterator<OndeEvent> events(Iterator<byte[]> rawRecords) {
        return decoded(Objects.requireNonNull(rawRecords, "rawRecords"));
    }

    /**
     * Smart-dispatch decoder for mixed-mode event streams (D49). Inspects byte 104 of the encoded
     * record — single-party records have {@code 0x00} at that offset (the high byte of {@code
     * intended_after_byte_len}, always 0 because {@code MAX_INTENDED_AFTER_SIZE} caps the value at
     * {@code 4096 < 256 << 24}); multi-party records have {@code 0x01} or {@code 0x02} (the {@code
     * multi_party_indicator}). Dispatches to {@link #decode(byte[])} or {@link
     * MultiPartyEventCodec#decode(byte[])} as appropriate.
     */
    public static OndeEvent decodeAuto(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        // Peek at byte 104 to distinguish single-party (intended_after high byte, always 0x00)
        // vs multi-party (indicator byte 0x01 or 0x02). See the §3.3 / D49.3 layouts.
        if (bytes.length > 104) {
            byte b = bytes[104];
            if (b == 0x01 || b == 0x02) {
                return MultiPartyEventCodec.decode(bytes);
            }
        }
        return decode(bytes);
    }

    private static Iterator<OndeEvent> decoded(Iterator<byte[]> raw) {
        return new Iterator<OndeEvent>() {
            @Override
            public boolean hasNext() {
                return raw.hasNext();
            }

            @Override
            public OndeEvent next() {
                return decodeAuto(raw.next());
            }
        };
    }

    private static byte[] readBytes(ByteBuffer buf, int n) {
        if (buf.remaining() < n) {
            throw new IllegalArgumentException(
                    "Truncated event record: need " + n + " bytes, have " + buf.remaining());
        }
        byte[] out = new byte[n];
        buf.get(out);
        return out;
    }
}
