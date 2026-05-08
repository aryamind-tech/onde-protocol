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

import io.onde.protocol.event.EventHash;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Well-known schema descriptor for the by-reference payload mode (PM.01, spec v2.4).
 *
 * <p>By-reference events declare {@code schema_hash = SCHEMA_HASH} so verifiers and consumers can
 * cryptographically distinguish them from inline events with one comparison. The hash is computed
 * the same way as application schemas (per {@code SchemaEventCodec.computeSchemaHash}) but over the
 * canonical {@code ContentRefProto} {@code FileDescriptorProto} bytes at the well-known version
 * {@code 1L}.
 *
 * <p>Keeping the schema_hash well-known and constant lets every Onde implementation (Java, Python,
 * future SDKs) recognise by-reference events without coordinating on a value out-of-band. The value
 * is fixed for {@code ContentRef v1}; a future v2 with new fields would mint a new schema_hash and
 * the old one would remain valid for legacy events.
 */
public final class ContentRefSchema {

    /**
     * The well-known content-ref schema version. Bumping this requires a new well-known SCHEMA_HASH
     * and a coordinated rollout across all SDKs.
     */
    public static final long VERSION = 1L;

    /**
     * Cached well-known {@code schema_hash} for by-reference events. Computed lazily on first
     * access; safe to reference repeatedly.
     */
    public static final byte[] SCHEMA_HASH = computeSchemaHash();

    private ContentRefSchema() {}

    /**
     * Returns {@code true} iff the given {@code schema_hash} from an {@link
     * io.onde.protocol.event.OndeEvent} signals a by-reference event.
     */
    public static boolean matches(byte[] eventSchemaHash) {
        if (eventSchemaHash == null || eventSchemaHash.length != EventHash.LENGTH) {
            return false;
        }
        return java.util.Arrays.equals(eventSchemaHash, SCHEMA_HASH);
    }

    private static byte[] computeSchemaHash() {
        // ContentRefProto descriptor bytes are stable across protoc invocations because the
        // .proto file is the source-of-truth wire schema. Hash them with the same recipe as
        // application schema hashes: SHA-256(proto_bytes || 0x00 || big-endian uint64(version)).
        byte[] descriptorBytes =
                io.onde.protocol.content.proto.ContentRef.getDescriptor()
                        .getFile()
                        .toProto()
                        .toByteArray();
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update(descriptorBytes);
            sha256.update((byte) 0x00);
            for (int shift = 56; shift >= 0; shift -= 8) {
                sha256.update((byte) (VERSION >>> shift));
            }
            return sha256.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in this JRE", e);
        }
    }
}
