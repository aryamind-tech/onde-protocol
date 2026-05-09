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
import io.onde.protocol.event.MultiPartyMode;
import io.onde.protocol.event.OndeEvent;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Wire format for persisting a multi-party {@link OndeEvent} (D49.4). Single-party events
 * (those with {@link MultiPartyMode#NONE}) keep the v3.0.7 {@link OndeEventCodec} encoding —
 * D43.5 byte-identity preserved. The multi-party encoding adds the multi-party preimage block
 * (per {@link HashComputer#preimageMultiParty}) and replaces the single signature with a
 * count-prefixed list of signatures.
 *
 * <p>Layout:
 *
 * <pre>
 *   preimage_bytes        (variable — produced by HashComputer.preimageMultiParty)
 *   signatures_count      ( 4 bytes, big-endian int)
 *   for each signature:
 *      signature_byte_len ( 4 bytes, big-endian int)
 *      signature_bytes    (signature_byte_len bytes — DER ECDSA)
 *   event_hash            (32 bytes — SHA-256 of the preimage above)
 * </pre>
 *
 * <p>Big-endian throughout, matching {@link HashComputer}. Pure stdlib.
 *
 * <p>Decoding dispatches via the {@code multi_party_indicator} byte that lives at fixed offset
 * {@code 32 + 8 + 32 + 32 = 104} inside the preimage. Callers that need to decode an event whose
 * multi-party-ness is unknown a-priori should peek at byte 104 of the encoded payload — if it is
 * {@code 0x00} OR if the encoded payload doesn't carry an indicator at all (i.e. it was produced
 * by the legacy {@link OndeEventCodec}), use {@link OndeEventCodec#decode(byte[])}; otherwise use
 * {@link #decode(byte[])}.
 */
public final class MultiPartyEventCodec {

    private static final int INT_BYTES = 4;

    private MultiPartyEventCodec() {}

    /**
     * Serialise a multi-party event to its self-contained byte representation. Throws if the
     * event's mode is {@link MultiPartyMode#NONE} — use {@link OndeEventCodec#encode(OndeEvent)}
     * for single-party events to preserve D43.5 byte-identity.
     */
    public static byte[] encode(OndeEvent event) {
        Objects.requireNonNull(event, "event");
        if (event.multiPartyMode() == MultiPartyMode.NONE) {
            throw new IllegalArgumentException(
                    "MultiPartyEventCodec only encodes multi-party events; use OndeEventCodec for"
                            + " single-party");
        }
        byte[] preimage =
                HashComputer.preimageMultiParty(
                        event.parentHash(),
                        event.hlc(),
                        event.schemaHash(),
                        event.producerKeyFingerprint(),
                        event.multiPartyMode(),
                        event.additionalSigners(),
                        event.thresholdRequired(),
                        event.payload(),
                        event.intendedAfter());
        List<byte[]> signatures = event.signatures();
        byte[] hashBytes = event.hash().toByteArray();

        int totalSigBytes = 0;
        for (byte[] s : signatures) {
            totalSigBytes += INT_BYTES + s.length;
        }
        ByteBuffer buf =
                ByteBuffer.allocate(
                        preimage.length + INT_BYTES + totalSigBytes + EventHash.LENGTH);
        buf.order(ByteOrder.BIG_ENDIAN);
        buf.put(preimage);
        buf.putInt(signatures.size());
        for (byte[] s : signatures) {
            buf.putInt(s.length);
            buf.put(s);
        }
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
        byte indicator = buf.get();
        MultiPartyMode mode = MultiPartyMode.fromIndicator(indicator);
        if (mode == MultiPartyMode.NONE) {
            throw new IllegalArgumentException(
                    "MultiPartyEventCodec.decode called on event with multi_party_indicator=0x00;"
                            + " use OndeEventCodec.decode instead");
        }
        int additionalCount = buf.getInt();
        if (additionalCount < 1 || additionalCount > OndeEvent.MAX_ADDITIONAL_SIGNERS) {
            throw new IllegalArgumentException(
                    "Invalid additional_signers_count: " + additionalCount);
        }
        List<byte[]> additionalSigners = new ArrayList<>(additionalCount);
        for (int i = 0; i < additionalCount; i++) {
            additionalSigners.add(
                    readBytes(buf, HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH));
        }
        int thresholdRequired = 0;
        if (mode == MultiPartyMode.THRESHOLD) {
            thresholdRequired = buf.getInt();
            int totalSigners = 1 + additionalCount;
            if (thresholdRequired < 1 || thresholdRequired > totalSigners) {
                throw new IllegalArgumentException(
                        "Invalid threshold_required: " + thresholdRequired);
            }
        }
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
        int signaturesCount = buf.getInt();
        if (signaturesCount < 1 || signaturesCount > 1 + additionalCount) {
            throw new IllegalArgumentException(
                    "Invalid signatures_count: " + signaturesCount);
        }
        List<byte[]> signatures = new ArrayList<>(signaturesCount);
        for (int i = 0; i < signaturesCount; i++) {
            int sigLen = buf.getInt();
            if (sigLen < 0) {
                throw new IllegalArgumentException("Negative signature length: " + sigLen);
            }
            signatures.add(readBytes(buf, sigLen));
        }
        byte[] hashBytes = readBytes(buf, EventHash.LENGTH);

        // Primary signature is signatures[0] for REQUIRED_ALL; for THRESHOLD it MAY be the
        // primary's signature OR the first non-primary signer's signature (if the primary did
        // not sign). Decode just stores signatures[0] as producerSignature; the OndeEvent
        // canonical-constructor invariants only require signatures.get(0) == producerSignature
        // for the NONE and REQUIRED_ALL modes, not THRESHOLD. The OndeEvent constructor below
        // relaxes that for THRESHOLD by setting producerSignature = signatures.get(0).
        byte[] producerSignature = signatures.get(0);
        return new OndeEvent(
                new EventHash(hashBytes),
                new EventHash(parent),
                hlc,
                schema,
                producerKeyFingerprint,
                payload,
                producerSignature,
                intendedAfter,
                mode,
                additionalSigners,
                signatures,
                thresholdRequired);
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
