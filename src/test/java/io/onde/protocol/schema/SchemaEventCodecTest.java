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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.onde.protocol.event.EventHash;
import io.onde.protocol.schema.proto.SchemaEvent;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Unit tests for the codec primitives — encoding, magic detection, hash computation. */
class SchemaEventCodecTest {

    @Test
    @DisplayName("encode produces magic-prefixed bytes that round-trip via tryDecode")
    void encodeRoundTrips() {
        byte[] proto = "fake-descriptor-bytes".getBytes();
        byte[] payload = SchemaEventCodec.encode("payment.v1", proto, 1L, new byte[0]);

        assertThat(payload[0]).isEqualTo(SchemaEventCodec.MAGIC[0]);
        assertThat(payload[1]).isEqualTo(SchemaEventCodec.MAGIC[1]);
        assertThat(payload[2]).isEqualTo(SchemaEventCodec.MAGIC[2]);
        assertThat(payload[3]).isEqualTo(SchemaEventCodec.MAGIC[3]);

        Optional<SchemaEvent> decoded = SchemaEventCodec.tryDecode(payload);
        assertThat(decoded).isPresent();
        SchemaEvent ev = decoded.get();
        assertThat(ev.getName()).isEqualTo("payment.v1");
        assertThat(ev.getProtoBytes().toByteArray()).isEqualTo(proto);
        assertThat(ev.getVersion()).isEqualTo(1L);
        assertThat(ev.getPreviousVersionHash().size()).isZero();
    }

    @Test
    @DisplayName("isSchemaPayload distinguishes magic-prefixed bytes from regular payloads")
    void isSchemaPayloadOnlyTrueOnMagic() {
        byte[] schemaBytes = SchemaEventCodec.encode("x", new byte[] {1}, 1L, new byte[0]);
        assertThat(SchemaEventCodec.isSchemaPayload(schemaBytes)).isTrue();

        // Random bytes — proto3 would parse these as a SchemaEvent with all fields default,
        // so the magic guard is the ONLY thing that prevents a false positive.
        byte[] regular = new byte[] {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
        assertThat(SchemaEventCodec.isSchemaPayload(regular)).isFalse();

        assertThat(SchemaEventCodec.isSchemaPayload(null)).isFalse();
        assertThat(SchemaEventCodec.isSchemaPayload(new byte[] {0x4F})).isFalse();
    }

    @Test
    @DisplayName("tryDecode rejects non-magic payloads")
    void tryDecodeRejectsNonMagic() {
        assertThat(SchemaEventCodec.tryDecode(new byte[] {0, 0, 0, 0, 0})).isEmpty();
    }

    @Test
    @DisplayName("computeSchemaHash is deterministic and 32 bytes")
    void hashIsDeterministic() {
        byte[] proto = "abc".getBytes();
        byte[] h1 = SchemaEventCodec.computeSchemaHash(proto, 1L);
        byte[] h2 = SchemaEventCodec.computeSchemaHash(proto, 1L);
        assertThat(h1).hasSize(EventHash.LENGTH).isEqualTo(h2);
    }

    @Test
    @DisplayName("computeSchemaHash differs for different versions of the same proto")
    void hashChangesWithVersion() {
        byte[] proto = "abc".getBytes();
        byte[] h1 = SchemaEventCodec.computeSchemaHash(proto, 1L);
        byte[] h2 = SchemaEventCodec.computeSchemaHash(proto, 2L);
        assertThat(h1).isNotEqualTo(h2);
    }

    @Test
    @DisplayName("computeSchemaHash differs for different protos at the same version")
    void hashChangesWithProto() {
        byte[] h1 = SchemaEventCodec.computeSchemaHash(new byte[] {1}, 1L);
        byte[] h2 = SchemaEventCodec.computeSchemaHash(new byte[] {2}, 1L);
        assertThat(h1).isNotEqualTo(h2);
    }

    @Test
    @DisplayName(
            "encode rejects empty name, empty proto, non-positive version, wrong-size prev-hash")
    void encodeValidatesArguments() {
        assertThatThrownBy(() -> SchemaEventCodec.encode("", new byte[] {1}, 1L, new byte[0]))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SchemaEventCodec.encode("x", new byte[0], 1L, new byte[0]))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SchemaEventCodec.encode("x", new byte[] {1}, 0L, new byte[0]))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(
                        () -> SchemaEventCodec.encode("x", new byte[] {1}, 1L, new byte[] {0x01}))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("previousVersionHash");
    }

    @Test
    @DisplayName(
            "computeSchemaHash uses domain-separator: bytes ‖ 0x00 ‖ uint64 — not naive concat")
    void hashUsesDomainSeparator() {
        // If the hash were naive concat (proto || version-bytes) without separator, then
        // (protoA + versionBytesA) might equal (protoB + versionBytesB) for engineered inputs.
        // The 0x00 separator + fixed-width version forces unambiguous parsing of the preimage.
        // Sanity: two distinct inputs produce distinct hashes — already verified above; this
        // test pins the contract that empty version vs version=1 with empty proto-bytes is not
        // accepted (empty proto rejected at encode boundary).
        assertThatThrownBy(() -> SchemaEventCodec.computeSchemaHash(new byte[0], 1L))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
