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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.onde.protocol.lifecycle.proto.NodeCertRotated;
import io.onde.protocol.lifecycle.proto.NodeTrustEstablished;
import io.onde.protocol.lifecycle.proto.NodeTrustRevoked;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class NodeTrustCodecTest {

    private static final byte[] CERT_HASH = repeated((byte) 0xAB);
    private static final byte[] OTHER_CERT_HASH = repeated((byte) 0xCD);
    private static final byte[] CERT_DER = "fake-x509-der-bytes".getBytes();

    // ---------- NodeTrustEstablished ----------

    @Test
    void establishedRoundTrip() {
        byte[] encoded =
                NodeTrustCodec.encodeEstablished(
                        "node-b", CERT_HASH, CERT_DER, 12345L, "TrustOnFirstConnectPolicy");
        NodeTrustEstablished e = NodeTrustCodec.tryDecodeEstablished(encoded).orElseThrow();
        assertThat(e.getNodeId()).isEqualTo("node-b");
        assertThat(e.getCertHash().toByteArray()).containsExactly(CERT_HASH);
        assertThat(e.getCertDer().toByteArray()).containsExactly(CERT_DER);
        assertThat(e.getEstablishedHlc()).isEqualTo(12345L);
        assertThat(e.getEstablishedVia()).isEqualTo("TrustOnFirstConnectPolicy");
    }

    /** D46.3 — chain replay must reproduce identical bytes for the same input. */
    @Test
    void establishedEncodingIsDeterministic() {
        byte[] first = NodeTrustCodec.encodeEstablished("n", CERT_HASH, CERT_DER, 1L, "p");
        byte[] second = NodeTrustCodec.encodeEstablished("n", CERT_HASH, CERT_DER, 1L, "p");
        assertThat(first).isEqualTo(second);
    }

    @Test
    void establishedRejectsEmptyNodeId() {
        assertThatThrownBy(
                        () ->
                                NodeTrustCodec.encodeEstablished(
                                        "", CERT_HASH, CERT_DER, 0L, "policy"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("nodeId");
    }

    @Test
    void establishedRejectsWrongLengthCertHash() {
        assertThatThrownBy(
                        () ->
                                NodeTrustCodec.encodeEstablished(
                                        "n", new byte[16], CERT_DER, 0L, "p"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("certHash");
    }

    @Test
    void establishedRejectsEmptyCertDer() {
        assertThatThrownBy(
                        () ->
                                NodeTrustCodec.encodeEstablished(
                                        "n", CERT_HASH, new byte[0], 0L, "p"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("certDer");
    }

    @Test
    void establishedRejectsEmptyEstablishedVia() {
        assertThatThrownBy(() -> NodeTrustCodec.encodeEstablished("n", CERT_HASH, CERT_DER, 0L, ""))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("establishedVia");
    }

    // ---------- NodeCertRotated ----------

    @Test
    void rotatedRoundTrip() {
        byte[] encoded =
                NodeTrustCodec.encodeRotated(
                        "node-a", CERT_HASH, OTHER_CERT_HASH, CERT_DER, 100L, 200L);
        NodeCertRotated r = NodeTrustCodec.tryDecodeRotated(encoded).orElseThrow();
        assertThat(r.getNodeId()).isEqualTo("node-a");
        assertThat(r.getOldCertHash().toByteArray()).containsExactly(CERT_HASH);
        assertThat(r.getNewCertHash().toByteArray()).containsExactly(OTHER_CERT_HASH);
        assertThat(r.getNewCertDer().toByteArray()).containsExactly(CERT_DER);
        assertThat(r.getRotatedHlc()).isEqualTo(100L);
        assertThat(r.getOldCertRetireHlc()).isEqualTo(200L);
    }

    @Test
    void rotatedEncodingIsDeterministic() {
        byte[] a = NodeTrustCodec.encodeRotated("n", CERT_HASH, OTHER_CERT_HASH, CERT_DER, 1L, 2L);
        byte[] b = NodeTrustCodec.encodeRotated("n", CERT_HASH, OTHER_CERT_HASH, CERT_DER, 1L, 2L);
        assertThat(a).isEqualTo(b);
    }

    @Test
    void rotatedRejectsRetireBeforeRotation() {
        assertThatThrownBy(
                        () ->
                                NodeTrustCodec.encodeRotated(
                                        "n", CERT_HASH, OTHER_CERT_HASH, CERT_DER, 100L, 50L))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("oldCertRetireHlc");
    }

    @Test
    void rotatedAcceptsRetireEqualToRotation() {
        byte[] encoded =
                NodeTrustCodec.encodeRotated("n", CERT_HASH, OTHER_CERT_HASH, CERT_DER, 100L, 100L);
        NodeCertRotated r = NodeTrustCodec.tryDecodeRotated(encoded).orElseThrow();
        assertThat(r.getOldCertRetireHlc()).isEqualTo(r.getRotatedHlc());
    }

    // ---------- NodeTrustRevoked ----------

    @Test
    void revokedRoundTrip() {
        byte[] encoded =
                NodeTrustCodec.encodeRevoked(
                        "node-c", CERT_HASH, NodeTrustCodec.REASON_COMPROMISE, 999L);
        NodeTrustRevoked r = NodeTrustCodec.tryDecodeRevoked(encoded).orElseThrow();
        assertThat(r.getNodeId()).isEqualTo("node-c");
        assertThat(r.getCertHash().toByteArray()).containsExactly(CERT_HASH);
        assertThat(r.getReason()).isEqualTo("compromise");
        assertThat(r.getRevokedHlc()).isEqualTo(999L);
    }

    @Test
    void revokedEncodingIsDeterministic() {
        byte[] a = NodeTrustCodec.encodeRevoked("n", CERT_HASH, NodeTrustCodec.REASON_EXPIRED, 1L);
        byte[] b = NodeTrustCodec.encodeRevoked("n", CERT_HASH, NodeTrustCodec.REASON_EXPIRED, 1L);
        assertThat(a).isEqualTo(b);
    }

    @Test
    void revokedRejectsEmptyReason() {
        assertThatThrownBy(() -> NodeTrustCodec.encodeRevoked("n", CERT_HASH, "", 0L))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("reason");
    }

    @Test
    void canonicalReasonsAreDistinct() {
        assertThat(NodeTrustCodec.REASON_COMPROMISE).isEqualTo("compromise");
        assertThat(NodeTrustCodec.REASON_DECOMMISSION).isEqualTo("decommission");
        assertThat(NodeTrustCodec.REASON_ROTATION_COMPLETE).isEqualTo("rotation_complete");
        assertThat(NodeTrustCodec.REASON_EXPIRED).isEqualTo("expired");
    }

    // ---------- garbage decode ----------

    @Test
    void tryDecodeReturnsEmptyOnGarbage() {
        byte[] garbage = {(byte) 0xFF, (byte) 0xFE, (byte) 0xFD, 0x00, 0x01};
        assertThat(NodeTrustCodec.tryDecodeEstablished(garbage)).isEmpty();
        assertThat(NodeTrustCodec.tryDecodeRotated(garbage)).isEmpty();
        assertThat(NodeTrustCodec.tryDecodeRevoked(garbage)).isEmpty();
    }

    // ---------- schema-hash constants ----------

    @Test
    void schemaHashConstantsAreThirtyTwoBytesAndDistinct() {
        assertThat(LifecycleSchemaHashes.NODE_TRUST_ESTABLISHED).hasSize(32);
        assertThat(LifecycleSchemaHashes.NODE_CERT_ROTATED).hasSize(32);
        assertThat(LifecycleSchemaHashes.NODE_TRUST_REVOKED).hasSize(32);

        // All three must differ from each other.
        assertThat(LifecycleSchemaHashes.NODE_TRUST_ESTABLISHED)
                .isNotEqualTo(LifecycleSchemaHashes.NODE_CERT_ROTATED);
        assertThat(LifecycleSchemaHashes.NODE_TRUST_ESTABLISHED)
                .isNotEqualTo(LifecycleSchemaHashes.NODE_TRUST_REVOKED);
        assertThat(LifecycleSchemaHashes.NODE_CERT_ROTATED)
                .isNotEqualTo(LifecycleSchemaHashes.NODE_TRUST_REVOKED);

        // And from the previously-established lifecycle constants.
        assertThat(LifecycleSchemaHashes.NODE_TRUST_ESTABLISHED)
                .isNotEqualTo(LifecycleSchemaHashes.SEGMENT_ROTATION);
        assertThat(LifecycleSchemaHashes.NODE_TRUST_ESTABLISHED)
                .isNotEqualTo(LifecycleSchemaHashes.AGGREGATION_PARTIAL);
        assertThat(LifecycleSchemaHashes.NODE_TRUST_ESTABLISHED)
                .isNotEqualTo(LifecycleSchemaHashes.INDEX_ENTRY);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
