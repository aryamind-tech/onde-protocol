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

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Encode and decode {@link ContentRef} into the canonical {@code OndeEvent.payload} byte sequence
 * (PM.01, spec v2.4). The payload of a by-reference event is:
 *
 * <pre>
 *   4 bytes : magic = "OCR1"
 *   N bytes : protobuf-serialised ContentRefProto.ContentRef
 * </pre>
 *
 * <p>The magic prefix lets consumers cheaply discriminate by-reference events from inline events
 * without parsing protobuf. The schema_hash on the event already does the same job
 * cryptographically (see {@link ContentRefSchema}); the magic prefix is an inexpensive defence in
 * depth and matches the pattern used by {@code CompoundEventCodec} ({@code "OCP1"}) and {@code
 * SchemaEventCodec} ({@code "OSP1"}).
 */
public final class ContentRefCodec {

    /** Magic prefix bytes (UTF-8 of {@code "OCR1"}). */
    public static final byte[] MAGIC = {0x4F, 0x43, 0x52, 0x31};

    /** Magic prefix length. */
    public static final int MAGIC_LENGTH = 4;

    private ContentRefCodec() {}

    /** Encode a {@link ContentRef} as the {@code payload} bytes of a by-reference OndeEvent. */
    public static byte[] encode(ContentRef ref) {
        Objects.requireNonNull(ref, "ref");
        io.onde.protocol.content.proto.ContentRef proto =
                io.onde.protocol.content.proto.ContentRef.newBuilder()
                        .setUri(ref.uri())
                        .setContentHash(ByteString.copyFrom(ref.contentHash()))
                        .setContentSize(ref.contentSize())
                        .setContentType(ref.contentType())
                        .build();
        byte[] body = proto.toByteArray();
        byte[] out = new byte[MAGIC_LENGTH + body.length];
        System.arraycopy(MAGIC, 0, out, 0, MAGIC_LENGTH);
        System.arraycopy(body, 0, out, MAGIC_LENGTH, body.length);
        return out;
    }

    /**
     * Decode the {@code payload} bytes of a by-reference OndeEvent. Throws {@link
     * IllegalArgumentException} if the magic prefix is missing or the body is not a valid {@code
     * ContentRefProto.ContentRef}.
     */
    public static ContentRef decode(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        if (payload.length < MAGIC_LENGTH) {
            throw new IllegalArgumentException(
                    "payload too short for a ContentRef: " + payload.length + " bytes");
        }
        byte[] head = Arrays.copyOf(payload, MAGIC_LENGTH);
        if (!Arrays.equals(head, MAGIC)) {
            throw new IllegalArgumentException(
                    "missing OCR1 magic prefix; got: "
                            + java.util.HexFormat.of().formatHex(head)
                            + " (expected: 4F43 5231)");
        }
        io.onde.protocol.content.proto.ContentRef proto;
        try {
            proto =
                    io.onde.protocol.content.proto.ContentRef.parseFrom(
                            Arrays.copyOfRange(payload, MAGIC_LENGTH, payload.length));
        } catch (InvalidProtocolBufferException e) {
            throw new IllegalArgumentException(
                    "ContentRefProto body is malformed: " + e.getMessage(), e);
        }
        return new ContentRef(
                proto.getUri(),
                proto.getContentHash().toByteArray(),
                proto.getContentSize(),
                proto.getContentType());
    }

    /**
     * Cheap discriminator. Returns {@code true} iff {@code payload} begins with the {@link #MAGIC}
     * bytes — a fast pre-check before invoking {@link #decode}.
     */
    public static boolean hasMagic(byte[] payload) {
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
}
