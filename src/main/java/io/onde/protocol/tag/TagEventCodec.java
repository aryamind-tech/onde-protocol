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

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.tag.proto.TagEvent;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Encode/decode the {@link TagEvent} bytes carried inside a tag-event payload field (T17, prompt
 * 04.02). Owns the magic-prefix detection that lets a consumer recognise a tag event without
 * parsing protobuf.
 *
 * <h2>Wire layout of the payload bytes</h2>
 *
 * <pre>
 *   offset 0..3 : MAGIC ("OTC1") — distinguishes a tag-created payload from a regular event
 *                                  payload. Without this guard, proto3 parsers happily parse
 *                                  arbitrary bytes as TagEvent (unknown fields are kept silently),
 *                                  so we'd false-positive every regular event.
 *   offset 4..N : protobuf-serialised TagEvent (name + target_chain + target_hash + note + signed_by)
 * </pre>
 *
 * <h2>Authority</h2>
 *
 * <p>The TagEvent's {@code signed_by} field carries the tagger's 32-byte producer-key fingerprint —
 * the same fingerprint that the parent OndeEvent already binds via its hash preimage and ECDSA
 * signature (T28 §19.2). The TagEvent field is a fast-inspection convenience; the authoritative
 * signature is still on the parent OndeEvent. A consumer that wants tamper-proof attribution should
 * verify the parent OndeEvent's signature, not just trust the {@code signed_by} field.
 */
public final class TagEventCodec {

    /** Magic prefix that marks a tag-created payload. UTF-8 of {@code "OTC1"}. 4 bytes. */
    public static final byte[] MAGIC = {0x4F, 0x54, 0x43, 0x31};

    /** Length of the magic prefix. */
    public static final int MAGIC_LENGTH = MAGIC.length;

    /**
     * Maximum bytes for the optional human-readable note. Bounds the payload size — without a cap,
     * a single tag could carry megabytes of free-form text and balloon the tags chain's storage. 4
     * KiB is generous for an audit description without being abusable.
     */
    public static final int NOTE_MAX_BYTES = 4 * 1024;

    private TagEventCodec() {
        // utility class — not instantiable
    }

    /**
     * Encode a {@link TagEvent} into payload bytes — magic + proto.
     *
     * @param name validated tag name (call {@link TagName#validate} first)
     * @param targetChain producerId of the chain being tagged; non-empty
     * @param targetHash 32-byte SHA-256 of the tagged event
     * @param note optional human description; null and empty both encode as the empty string
     * @param signedBy 32-byte fingerprint of the tagger's producer key
     */
    public static byte[] encode(
            String name, String targetChain, byte[] targetHash, String note, byte[] signedBy) {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(targetChain, "targetChain");
        Objects.requireNonNull(targetHash, "targetHash");
        Objects.requireNonNull(signedBy, "signedBy");
        TagName.validate(name);
        if (targetChain.isEmpty()) {
            throw new IllegalArgumentException("targetChain must not be empty");
        }
        if (targetHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "targetHash must be " + EventHash.LENGTH + " bytes, got " + targetHash.length);
        }
        if (signedBy.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "signedBy must be " + EventHash.LENGTH + " bytes, got " + signedBy.length);
        }
        String noteOrEmpty = note == null ? "" : note;
        if (noteOrEmpty.getBytes(StandardCharsets.UTF_8).length > NOTE_MAX_BYTES) {
            throw new IllegalArgumentException(
                    "note exceeds maximum of " + NOTE_MAX_BYTES + " bytes when UTF-8 encoded");
        }

        TagEvent payload =
                TagEvent.newBuilder()
                        .setName(name)
                        .setTargetChain(targetChain)
                        .setTargetHash(ByteString.copyFrom(targetHash))
                        .setNote(noteOrEmpty)
                        .setSignedBy(ByteString.copyFrom(signedBy))
                        .build();

        byte[] proto = payload.toByteArray();
        byte[] out = new byte[MAGIC_LENGTH + proto.length];
        System.arraycopy(MAGIC, 0, out, 0, MAGIC_LENGTH);
        System.arraycopy(proto, 0, out, MAGIC_LENGTH, proto.length);
        return out;
    }

    /** True iff {@code payload} starts with the tag-event magic prefix. */
    public static boolean isTagPayload(byte[] payload) {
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
     * Decode payload bytes back into the {@link TagEvent} protobuf, or empty if {@code payload}
     * doesn't carry the magic prefix or fails to parse cleanly.
     */
    public static Optional<TagEvent> tryDecode(byte[] payload) {
        if (!isTagPayload(payload)) {
            return Optional.empty();
        }
        try {
            TagEvent parsed =
                    TagEvent.parseFrom(Arrays.copyOfRange(payload, MAGIC_LENGTH, payload.length));
            return Optional.of(parsed);
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }
}
