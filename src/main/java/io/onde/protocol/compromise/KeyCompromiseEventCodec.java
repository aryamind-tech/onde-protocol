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

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import io.onde.protocol.compromise.proto.KeyCompromisedEvent;
import io.onde.protocol.event.EventHash;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Encode/decode the {@link KeyCompromisedEvent} bytes carried inside a key-compromised payload
 * field (T19, prompt 04.03). Owns the magic-prefix detection that lets a consumer recognise a
 * compromise event without parsing protobuf.
 *
 * <h2>Wire layout of the payload bytes</h2>
 *
 * <pre>
 *   offset 0..3 : MAGIC ("OKC1") — distinguishes a key-compromised payload from a regular event
 *                                  payload. Without this guard, proto3 parsers happily parse
 *                                  arbitrary bytes as KeyCompromisedEvent (unknown fields are kept
 *                                  silently), so we'd false-positive every regular event on the
 *                                  compromise chain.
 *   offset 4..N : protobuf-serialised KeyCompromisedEvent
 * </pre>
 *
 * <h2>Replacement-key invariant</h2>
 *
 * <p>{@link #encode} rejects payloads where {@code replacement_key_fingerprint} equals {@code
 * compromised_key_fingerprint}. Declaring a key compromised and naming itself as the replacement is
 * nonsense — the verifier would have nothing to rotate to — and we want the failure as early as
 * possible, before bytes hit the chain.
 *
 * <h2>Window invariant</h2>
 *
 * <p>{@link #encode} rejects payloads where {@code suspectedFrom > suspectedUntil}. Both bounds are
 * inclusive (per the prompt's "compromise window is inclusive of boundaries"); a zero-length window
 * where from == until is permitted (declares a single-HLC compromise) but a negatively oriented one
 * is meaningless.
 */
public final class KeyCompromiseEventCodec {

    /** Magic prefix that marks a key-compromised payload. UTF-8 of {@code "OKC1"}. 4 bytes. */
    public static final byte[] MAGIC = {0x4F, 0x4B, 0x43, 0x31};

    /** Length of the magic prefix. */
    public static final int MAGIC_LENGTH = MAGIC.length;

    private KeyCompromiseEventCodec() {
        // utility class — not instantiable
    }

    /**
     * Encode a {@link KeyCompromisedEvent} into payload bytes — magic + proto.
     *
     * @param compromisedKeyFingerprint 32-byte fingerprint of the compromised public key
     * @param suspectedFrom packed HLC, inclusive lower bound of the compromise window
     * @param suspectedUntil packed HLC, inclusive upper bound; must be {@code >= suspectedFrom}
     * @param reportedBy 32-byte fingerprint of the reporting entity (producer or authority)
     * @param replacementKeyFingerprint 32-byte fingerprint of the replacement key; must differ from
     *     {@code compromisedKeyFingerprint}
     */
    public static byte[] encode(
            byte[] compromisedKeyFingerprint,
            long suspectedFrom,
            long suspectedUntil,
            byte[] reportedBy,
            byte[] replacementKeyFingerprint) {
        Objects.requireNonNull(compromisedKeyFingerprint, "compromisedKeyFingerprint");
        Objects.requireNonNull(reportedBy, "reportedBy");
        Objects.requireNonNull(replacementKeyFingerprint, "replacementKeyFingerprint");
        if (compromisedKeyFingerprint.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "compromisedKeyFingerprint must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + compromisedKeyFingerprint.length);
        }
        if (reportedBy.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "reportedBy must be " + EventHash.LENGTH + " bytes, got " + reportedBy.length);
        }
        if (replacementKeyFingerprint.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "replacementKeyFingerprint must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + replacementKeyFingerprint.length);
        }
        if (Arrays.equals(replacementKeyFingerprint, compromisedKeyFingerprint)) {
            throw new IllegalArgumentException(
                    "replacementKeyFingerprint must differ from compromisedKeyFingerprint");
        }
        if (suspectedFrom > suspectedUntil) {
            throw new IllegalArgumentException(
                    "suspectedFrom ("
                            + suspectedFrom
                            + ") must not exceed suspectedUntil ("
                            + suspectedUntil
                            + ")");
        }

        KeyCompromisedEvent payload =
                KeyCompromisedEvent.newBuilder()
                        .setCompromisedKeyFingerprint(
                                ByteString.copyFrom(compromisedKeyFingerprint))
                        .setSuspectedFrom(suspectedFrom)
                        .setSuspectedUntil(suspectedUntil)
                        .setReportedBy(ByteString.copyFrom(reportedBy))
                        .setReplacementKeyFingerprint(
                                ByteString.copyFrom(replacementKeyFingerprint))
                        .build();

        byte[] proto = payload.toByteArray();
        byte[] out = new byte[MAGIC_LENGTH + proto.length];
        System.arraycopy(MAGIC, 0, out, 0, MAGIC_LENGTH);
        System.arraycopy(proto, 0, out, MAGIC_LENGTH, proto.length);
        return out;
    }

    /** True iff {@code payload} starts with the key-compromised magic prefix. */
    public static boolean isCompromisePayload(byte[] payload) {
        if (payload == null || payload.length < MAGIC_LENGTH) {
            return false;
        }
        for (int i = 0; i < MAGIC_LENGTH; i++) {
            if (payload[i] != MAGIC[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * Decode payload bytes back into the {@link KeyCompromisedEvent} protobuf, or empty if {@code
     * payload} doesn't carry the magic prefix or fails to parse cleanly.
     */
    public static Optional<KeyCompromisedEvent> tryDecode(byte[] payload) {
        if (!isCompromisePayload(payload)) {
            return Optional.empty();
        }
        try {
            KeyCompromisedEvent parsed =
                    KeyCompromisedEvent.parseFrom(
                            Arrays.copyOfRange(payload, MAGIC_LENGTH, payload.length));
            return Optional.of(parsed);
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }
}
