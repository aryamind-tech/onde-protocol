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

import io.onde.protocol.lifecycle.proto.ExternalTimeAnchor;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class ExternalTimeAnchorCodecTest {

    private static final byte[] CHAIN_HASH = repeated((byte) 0x55);
    private static final byte[] TOKEN_BYTES = new byte[] {0x30, 0x42, 0x01, 0x02, 0x03, 0x04};

    @Test
    void roundTrip() {
        byte[] encoded =
                ExternalTimeAnchorCodec.encode(
                        CHAIN_HASH, TOKEN_BYTES, "DigiCert SHA-256 RSA4096 TSA", 999L);
        ExternalTimeAnchor a = ExternalTimeAnchorCodec.tryDecode(encoded).orElseThrow();
        assertThat(a.getAnchoredChainHash().toByteArray()).containsExactly(CHAIN_HASH);
        assertThat(a.getRfc3161Token().toByteArray()).containsExactly(TOKEN_BYTES);
        assertThat(a.getTsaIdentity()).isEqualTo("DigiCert SHA-256 RSA4096 TSA");
        assertThat(a.getAnchoredHlc()).isEqualTo(999L);
    }

    @Test
    void encodingDeterministic() {
        // Two encodes from identical inputs produce byte-identical output. Required for D45.5-style
        // chain-replay invariants and cross-impl wire conformance (Phase 8).
        byte[] a = ExternalTimeAnchorCodec.encode(CHAIN_HASH, TOKEN_BYTES, "FreeTSA", 1L);
        byte[] b = ExternalTimeAnchorCodec.encode(CHAIN_HASH, TOKEN_BYTES, "FreeTSA", 1L);
        assertThat(a).isEqualTo(b);
    }

    @Test
    void emptyTsaIdentityIsAllowed() {
        // The cryptographic identity of the TSA lives inside the token's signerInfo; tsa_identity
        // is operator diagnostics only — empty is valid.
        byte[] encoded = ExternalTimeAnchorCodec.encode(CHAIN_HASH, TOKEN_BYTES, "", 0L);
        ExternalTimeAnchor a = ExternalTimeAnchorCodec.tryDecode(encoded).orElseThrow();
        assertThat(a.getTsaIdentity()).isEmpty();
    }

    @Test
    void rejectsWrongChainHashLength() {
        assertThatThrownBy(
                        () ->
                                ExternalTimeAnchorCodec.encode(
                                        new byte[16], TOKEN_BYTES, "FreeTSA", 0L))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("anchoredChainHash");
    }

    @Test
    void rejectsEmptyToken() {
        assertThatThrownBy(
                        () ->
                                ExternalTimeAnchorCodec.encode(
                                        CHAIN_HASH, new byte[0], "FreeTSA", 0L))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("rfc3161Token");
    }

    @Test
    void rejectsNullArguments() {
        assertThatThrownBy(() -> ExternalTimeAnchorCodec.encode(null, TOKEN_BYTES, "FreeTSA", 0L))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> ExternalTimeAnchorCodec.encode(CHAIN_HASH, null, "FreeTSA", 0L))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> ExternalTimeAnchorCodec.encode(CHAIN_HASH, TOKEN_BYTES, null, 0L))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void decodeRejectsGarbageGracefully() {
        // The codec returns Optional.empty() rather than throwing, so a verifier traversing a chain
        // with a corrupted anchor payload reports event-level FAIL without exception unwinding.
        byte[] notProto = new byte[] {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
        assertThat(ExternalTimeAnchorCodec.tryDecode(notProto)).isEmpty();
    }

    @Test
    void schemaHashIsThirtyTwoBytesAndDistinct() {
        assertThat(LifecycleSchemaHashes.EXTERNAL_TIME_ANCHOR).hasSize(32);
        // Distinct from every other lifecycle schema hash registered to date.
        assertThat(LifecycleSchemaHashes.EXTERNAL_TIME_ANCHOR)
                .isNotEqualTo(LifecycleSchemaHashes.SEGMENT_ROTATION)
                .isNotEqualTo(LifecycleSchemaHashes.AGGREGATION_PARTIAL)
                .isNotEqualTo(LifecycleSchemaHashes.INDEX_ENTRY)
                .isNotEqualTo(LifecycleSchemaHashes.NODE_TRUST_ESTABLISHED)
                .isNotEqualTo(LifecycleSchemaHashes.NODE_CERT_ROTATED)
                .isNotEqualTo(LifecycleSchemaHashes.NODE_TRUST_REVOKED)
                .isNotEqualTo(LifecycleSchemaHashes.PRODUCER_REGISTERED)
                .isNotEqualTo(LifecycleSchemaHashes.CONSUMER_ERROR);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
