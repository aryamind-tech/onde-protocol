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
import io.onde.protocol.lifecycle.proto.NodeCertRotated;
import io.onde.protocol.lifecycle.proto.NodeTrustEstablished;
import io.onde.protocol.lifecycle.proto.NodeTrustRevoked;
import java.util.Objects;
import java.util.Optional;

/**
 * Encode / decode the three node-trust lifecycle event payload bytes carried inside an OndeEvent's
 * payload field for events on the reserved {@code node-trust/{cluster_id}} chain (D46.3, prompt
 * 09.10). Wraps the protos with bounds checking and deterministic serialization.
 *
 * <h2>Type discriminator</h2>
 *
 * <p>Event type is identified by the parent OndeEvent's {@code schema_hash} matching one of the
 * {@link LifecycleSchemaHashes} constants ({@code NODE_TRUST_ESTABLISHED}, {@code
 * NODE_CERT_ROTATED}, {@code NODE_TRUST_REVOKED}), NOT by a magic prefix on the payload. Same
 * pattern as the IndexEntry / SegmentRotation / AggregationPartial codecs.
 *
 * <h2>Bounds</h2>
 *
 * <ul>
 *   <li>{@code node_id}: non-empty UTF-8 string.
 *   <li>{@code cert_hash} / {@code old_cert_hash} / {@code new_cert_hash}: exactly 32 bytes
 *       (SHA-256 of the cert DER).
 *   <li>{@code cert_der} / {@code new_cert_der}: non-empty bytes (the X.509 DER blob).
 *   <li>{@code reason}: free-form, non-empty UTF-8 string.
 * </ul>
 */
public final class NodeTrustCodec {

    private NodeTrustCodec() {}

    // ---------- NodeTrustEstablished ----------

    /**
     * Encode a {@link NodeTrustEstablished} event payload. Reproducible: protobuf-3 deterministic
     * serialization yields the same bytes for the same input — required for D46.6 chain-replay
     * recovery of the trust store.
     */
    public static byte[] encodeEstablished(
            String nodeId,
            byte[] certHash,
            byte[] certDer,
            long establishedHlc,
            String establishedVia) {
        return buildEstablished(nodeId, certHash, certDer, establishedHlc, establishedVia)
                .toByteArray();
    }

    public static NodeTrustEstablished buildEstablished(
            String nodeId,
            byte[] certHash,
            byte[] certDer,
            long establishedHlc,
            String establishedVia) {
        validateNodeId(nodeId);
        validateCertHash(certHash, "certHash");
        validateCertDer(certDer, "certDer");
        Objects.requireNonNull(establishedVia, "establishedVia");
        if (establishedVia.isEmpty()) {
            throw new IllegalArgumentException("establishedVia must not be empty");
        }
        return NodeTrustEstablished.newBuilder()
                .setNodeId(nodeId)
                .setCertHash(ByteString.copyFrom(certHash))
                .setCertDer(ByteString.copyFrom(certDer))
                .setEstablishedHlc(establishedHlc)
                .setEstablishedVia(establishedVia)
                .build();
    }

    public static Optional<NodeTrustEstablished> tryDecodeEstablished(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        try {
            return Optional.of(NodeTrustEstablished.parseFrom(payload));
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }

    // ---------- NodeCertRotated ----------

    public static byte[] encodeRotated(
            String nodeId,
            byte[] oldCertHash,
            byte[] newCertHash,
            byte[] newCertDer,
            long rotatedHlc,
            long oldCertRetireHlc) {
        return buildRotated(
                        nodeId, oldCertHash, newCertHash, newCertDer, rotatedHlc, oldCertRetireHlc)
                .toByteArray();
    }

    public static NodeCertRotated buildRotated(
            String nodeId,
            byte[] oldCertHash,
            byte[] newCertHash,
            byte[] newCertDer,
            long rotatedHlc,
            long oldCertRetireHlc) {
        validateNodeId(nodeId);
        validateCertHash(oldCertHash, "oldCertHash");
        validateCertHash(newCertHash, "newCertHash");
        validateCertDer(newCertDer, "newCertDer");
        if (oldCertRetireHlc < rotatedHlc) {
            throw new IllegalArgumentException(
                    "oldCertRetireHlc must be >= rotatedHlc: "
                            + oldCertRetireHlc
                            + " < "
                            + rotatedHlc);
        }
        return NodeCertRotated.newBuilder()
                .setNodeId(nodeId)
                .setOldCertHash(ByteString.copyFrom(oldCertHash))
                .setNewCertHash(ByteString.copyFrom(newCertHash))
                .setNewCertDer(ByteString.copyFrom(newCertDer))
                .setRotatedHlc(rotatedHlc)
                .setOldCertRetireHlc(oldCertRetireHlc)
                .build();
    }

    public static Optional<NodeCertRotated> tryDecodeRotated(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        try {
            return Optional.of(NodeCertRotated.parseFrom(payload));
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }

    // ---------- NodeTrustRevoked ----------

    /** Canonical reason: explicit operator-initiated revocation of a compromised node. */
    public static final String REASON_COMPROMISE = "compromise";

    /** Canonical reason: revocation that follows a node decommission. */
    public static final String REASON_DECOMMISSION = "decommission";

    /** Canonical reason: rotation TTL expired; old cert no longer valid. */
    public static final String REASON_ROTATION_COMPLETE = "rotation_complete";

    /** Canonical reason: cert presented at handshake was past notAfter; auto-revoke per D46.6. */
    public static final String REASON_EXPIRED = "expired";

    public static byte[] encodeRevoked(
            String nodeId, byte[] certHash, String reason, long revokedHlc) {
        return buildRevoked(nodeId, certHash, reason, revokedHlc).toByteArray();
    }

    public static NodeTrustRevoked buildRevoked(
            String nodeId, byte[] certHash, String reason, long revokedHlc) {
        validateNodeId(nodeId);
        validateCertHash(certHash, "certHash");
        Objects.requireNonNull(reason, "reason");
        if (reason.isEmpty()) {
            throw new IllegalArgumentException("reason must not be empty");
        }
        return NodeTrustRevoked.newBuilder()
                .setNodeId(nodeId)
                .setCertHash(ByteString.copyFrom(certHash))
                .setReason(reason)
                .setRevokedHlc(revokedHlc)
                .build();
    }

    public static Optional<NodeTrustRevoked> tryDecodeRevoked(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        try {
            return Optional.of(NodeTrustRevoked.parseFrom(payload));
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }

    // ---------- shared validation ----------

    private static void validateNodeId(String nodeId) {
        Objects.requireNonNull(nodeId, "nodeId");
        if (nodeId.isEmpty()) {
            throw new IllegalArgumentException("nodeId must not be empty");
        }
    }

    private static void validateCertHash(byte[] hash, String field) {
        Objects.requireNonNull(hash, field);
        if (hash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    field + " must be " + EventHash.LENGTH + " bytes, got " + hash.length);
        }
    }

    private static void validateCertDer(byte[] der, String field) {
        Objects.requireNonNull(der, field);
        if (der.length == 0) {
            throw new IllegalArgumentException(field + " must not be empty");
        }
    }
}
