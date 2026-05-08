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
package io.onde.protocol.schema;

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.schema.proto.SchemaEvent;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Encode/decode the {@link SchemaEvent} bytes carried inside a SchemaEvent payload field (T26,
 * prompt 04.01). Owns the magic-prefix detection that lets a consumer recognise a schema event
 * without parsing protobuf, and the schema-hash computation that pins the schema's identity.
 *
 * <h2>Wire layout of the payload bytes</h2>
 *
 * <pre>
 *   offset 0..3 : MAGIC ("OSP1") — distinguishes a schema-event payload from a regular event
 *                                  payload. Without this guard, proto3 parsers happily parse
 *                                  arbitrary bytes as SchemaEvent (unknown fields are kept
 *                                  silently), so we'd false-positive every regular event.
 *   offset 4..N : protobuf-serialised SchemaEvent (name + proto_bytes + version + previous_version_hash)
 * </pre>
 *
 * <h2>Schema identity</h2>
 *
 * <p>The schema hash is {@code SHA-256(proto_bytes || 0x00 || big-endian uint64(version))}. The
 * {@code 0x00} separator prevents a length-extension trick where a different (proto_bytes, version)
 * split could collide on the same hash — same domain-separation pattern compound's {@code subHash}
 * uses.
 */
public final class SchemaEventCodec {

    /** Magic prefix that marks a schema-event payload. UTF-8 of {@code "OSP1"}. 4 bytes. */
    public static final byte[] MAGIC = {0x4F, 0x53, 0x50, 0x31};

    /** Length of the magic prefix. */
    public static final int MAGIC_LENGTH = MAGIC.length;

    /** Domain separator inside the schema-hash preimage. */
    private static final byte[] SCHEMA_HASH_SEPARATOR = {0x00};

    private SchemaEventCodec() {
        // utility class — not instantiable
    }

    /**
     * Encode a {@link SchemaEvent} into payload bytes — magic + proto.
     *
     * @param name human-readable schema name (e.g. {@code "payment.processed.v1"}); must be
     *     non-empty
     * @param protoBytes binary {@code FileDescriptorProto} for the schema; must be non-empty
     * @param version monotonic per-producer version; must be {@code > 0}
     * @param previousVersionHash 32-byte SHA-256 of the predecessor schema, or empty bytes for the
     *     first version on the chain
     */
    public static byte[] encode(
            String name, byte[] protoBytes, long version, byte[] previousVersionHash) {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(protoBytes, "protoBytes");
        Objects.requireNonNull(previousVersionHash, "previousVersionHash");
        if (name.isEmpty()) {
            throw new IllegalArgumentException("name must not be empty");
        }
        if (protoBytes.length == 0) {
            throw new IllegalArgumentException("protoBytes must not be empty");
        }
        if (version <= 0) {
            throw new IllegalArgumentException("version must be positive, got " + version);
        }
        if (previousVersionHash.length != 0 && previousVersionHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "previousVersionHash must be empty or "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + previousVersionHash.length);
        }

        SchemaEvent payload =
                SchemaEvent.newBuilder()
                        .setName(name)
                        .setProtoBytes(ByteString.copyFrom(protoBytes))
                        .setVersion(version)
                        .setPreviousVersionHash(ByteString.copyFrom(previousVersionHash))
                        .build();

        byte[] proto = payload.toByteArray();
        byte[] out = new byte[MAGIC_LENGTH + proto.length];
        System.arraycopy(MAGIC, 0, out, 0, MAGIC_LENGTH);
        System.arraycopy(proto, 0, out, MAGIC_LENGTH, proto.length);
        return out;
    }

    /** True iff {@code payload} starts with the schema-event magic prefix. */
    public static boolean isSchemaPayload(byte[] payload) {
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
     * Decode payload bytes back into the {@link SchemaEvent} protobuf, or empty if {@code payload}
     * doesn't carry the magic prefix or fails to parse cleanly. Lenient on extra bytes after the
     * proto (proto3 parser handles those).
     */
    public static Optional<SchemaEvent> tryDecode(byte[] payload) {
        if (!isSchemaPayload(payload)) {
            return Optional.empty();
        }
        try {
            SchemaEvent parsed =
                    SchemaEvent.parseFrom(
                            Arrays.copyOfRange(payload, MAGIC_LENGTH, payload.length));
            return Optional.of(parsed);
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }

    /**
     * Compute the schema hash for a (proto_bytes, version) pair. Deterministic — the same inputs
     * always yield the same 32-byte hash, so two producers publishing the same descriptor at the
     * same version produce the same {@code schema_hash} and can share a cached descriptor.
     */
    public static byte[] computeSchemaHash(byte[] protoBytes, long version) {
        Objects.requireNonNull(protoBytes, "protoBytes");
        if (protoBytes.length == 0) {
            throw new IllegalArgumentException("protoBytes must not be empty");
        }
        if (version <= 0) {
            throw new IllegalArgumentException("version must be positive, got " + version);
        }
        MessageDigest md = sha256();
        md.update(protoBytes);
        md.update(SCHEMA_HASH_SEPARATOR);
        ByteBuffer buf = ByteBuffer.allocate(Long.BYTES);
        buf.putLong(version);
        md.update(buf.array());
        return md.digest();
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
