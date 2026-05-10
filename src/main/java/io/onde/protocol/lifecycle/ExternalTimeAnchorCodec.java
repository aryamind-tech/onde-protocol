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
import io.onde.protocol.lifecycle.proto.ExternalTimeAnchor;
import java.util.Objects;
import java.util.Optional;

/**
 * Encode / decode the {@link ExternalTimeAnchor} bytes carried inside an OndeEvent's payload field
 * for events on a producer's chain that record an externally-issued RFC 3161 trusted timestamp
 * (D50.1, prompt 09.14).
 *
 * <h2>Type discriminator</h2>
 *
 * <p>External-time-anchor events are identified by their {@code schema_hash} matching {@link
 * LifecycleSchemaHashes#EXTERNAL_TIME_ANCHOR}, NOT by a magic prefix on the payload. Mirrors {@link
 * IndexEntryCodec}, {@link AggregationPartialCodec} and {@link NodeTrustCodec} — schema-hash-only
 * type discrimination is the established pattern for lifecycle events.
 *
 * <h2>Bounds</h2>
 *
 * <ul>
 *   <li>{@code anchored_chain_hash}: exactly 32 bytes (SHA-256 of the chain head at anchor time).
 *   <li>{@code rfc3161_token}: non-empty DER bytes; not parsed by this codec — verifier-side
 *       responsibility (see {@code onde-verify}'s {@code Rfc3161AnchorVerifier}).
 *   <li>{@code tsa_identity}: free-form, may be empty (cryptographic identity lives inside the
 *       token's signerInfo; this field is operator-readable diagnostics only).
 * </ul>
 */
public final class ExternalTimeAnchorCodec {

    private ExternalTimeAnchorCodec() {
        // utility class — not instantiable
    }

    /**
     * Encode an {@link ExternalTimeAnchor} to canonical proto bytes. Reproducible: the same input
     * always produces the same output bytes (protobuf-3 deterministic serialization).
     */
    public static byte[] encode(
            byte[] anchoredChainHash, byte[] rfc3161Token, String tsaIdentity, long anchoredHlc) {
        return build(anchoredChainHash, rfc3161Token, tsaIdentity, anchoredHlc).toByteArray();
    }

    /** Build the {@link ExternalTimeAnchor} proto with the same validation as {@link #encode}. */
    public static ExternalTimeAnchor build(
            byte[] anchoredChainHash, byte[] rfc3161Token, String tsaIdentity, long anchoredHlc) {
        Objects.requireNonNull(anchoredChainHash, "anchoredChainHash");
        Objects.requireNonNull(rfc3161Token, "rfc3161Token");
        Objects.requireNonNull(tsaIdentity, "tsaIdentity");
        if (anchoredChainHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "anchoredChainHash must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + anchoredChainHash.length);
        }
        if (rfc3161Token.length == 0) {
            throw new IllegalArgumentException("rfc3161Token must not be empty");
        }
        return ExternalTimeAnchor.newBuilder()
                .setAnchoredChainHash(ByteString.copyFrom(anchoredChainHash))
                .setRfc3161Token(ByteString.copyFrom(rfc3161Token))
                .setTsaIdentity(tsaIdentity)
                .setAnchoredHlc(anchoredHlc)
                .build();
    }

    /**
     * Decode payload bytes back into the {@link ExternalTimeAnchor} protobuf, or empty if the bytes
     * do not parse cleanly. Caller is responsible for verifying the parent OndeEvent's {@code
     * schema_hash} equals {@link LifecycleSchemaHashes#EXTERNAL_TIME_ANCHOR} before invoking — this
     * codec does not perform that check.
     */
    public static Optional<ExternalTimeAnchor> tryDecode(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        try {
            return Optional.of(ExternalTimeAnchor.parseFrom(payload));
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }
}
