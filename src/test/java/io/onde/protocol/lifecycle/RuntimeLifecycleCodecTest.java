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

import io.onde.protocol.lifecycle.proto.ConsumerError;
import io.onde.protocol.lifecycle.proto.ProducerRegistered;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RuntimeLifecycleCodecTest {

    private static final byte[] FINGERPRINT = repeated((byte) 0x33);
    private static final byte[] EVENT_HASH = repeated((byte) 0xAA);

    @Test
    void registeredRoundTrip() {
        Map<String, String> meta = Map.of("host", "node-a", "version", "0.1.0");
        byte[] encoded =
                RuntimeLifecycleCodec.encodeRegistered("payments", FINGERPRINT, 12345L, meta);
        ProducerRegistered r = RuntimeLifecycleCodec.tryDecodeRegistered(encoded).orElseThrow();
        assertThat(r.getProducerId()).isEqualTo("payments");
        assertThat(r.getProducerKeyFingerprint().toByteArray()).containsExactly(FINGERPRINT);
        assertThat(r.getRegisteredHlc()).isEqualTo(12345L);
        assertThat(r.getMetadataMap())
                .containsEntry("host", "node-a")
                .containsEntry("version", "0.1.0");
    }

    @Test
    void registeredEncodingDeterministic() {
        Map<String, String> meta = Map.of("k", "v");
        byte[] a = RuntimeLifecycleCodec.encodeRegistered("p", FINGERPRINT, 1L, meta);
        byte[] b = RuntimeLifecycleCodec.encodeRegistered("p", FINGERPRINT, 1L, meta);
        assertThat(a).isEqualTo(b);
    }

    @Test
    void registeredRejectsEmptyProducerId() {
        assertThatThrownBy(
                        () -> RuntimeLifecycleCodec.encodeRegistered("", FINGERPRINT, 0L, Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("producerId");
    }

    @Test
    void registeredRejectsWrongFingerprintLength() {
        assertThatThrownBy(
                        () ->
                                RuntimeLifecycleCodec.encodeRegistered(
                                        "p", new byte[16], 0L, Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("producerKeyFingerprint");
    }

    @Test
    void errorRoundTrip() {
        byte[] encoded =
                RuntimeLifecycleCodec.encodeError(
                        "consumer-1", EVENT_HASH, "java.lang.IllegalStateException", "boom", 99L);
        ConsumerError e = RuntimeLifecycleCodec.tryDecodeError(encoded).orElseThrow();
        assertThat(e.getConsumerId()).isEqualTo("consumer-1");
        assertThat(e.getFailingEventHash().toByteArray()).containsExactly(EVENT_HASH);
        assertThat(e.getExceptionClass()).isEqualTo("java.lang.IllegalStateException");
        assertThat(e.getExceptionMessage()).isEqualTo("boom");
        assertThat(e.getFailedAtHlc()).isEqualTo(99L);
    }

    @Test
    void errorEncodingDeterministic() {
        byte[] a = RuntimeLifecycleCodec.encodeError("c", EVENT_HASH, "X", "msg", 1L);
        byte[] b = RuntimeLifecycleCodec.encodeError("c", EVENT_HASH, "X", "msg", 1L);
        assertThat(a).isEqualTo(b);
    }

    @Test
    void errorAcceptsEmptyMessageButRejectsEmptyClass() {
        // Empty exception message is valid (some exceptions have null message → rendered as "").
        byte[] encoded = RuntimeLifecycleCodec.encodeError("c", EVENT_HASH, "Klass", "", 1L);
        assertThat(
                        RuntimeLifecycleCodec.tryDecodeError(encoded)
                                .orElseThrow()
                                .getExceptionMessage())
                .isEmpty();

        assertThatThrownBy(() -> RuntimeLifecycleCodec.encodeError("c", EVENT_HASH, "", "msg", 1L))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("exceptionClass");
    }

    @Test
    void schemaHashesAreThirtyTwoBytesAndDistinct() {
        assertThat(LifecycleSchemaHashes.PRODUCER_REGISTERED).hasSize(32);
        assertThat(LifecycleSchemaHashes.CONSUMER_ERROR).hasSize(32);
        assertThat(LifecycleSchemaHashes.PRODUCER_REGISTERED)
                .isNotEqualTo(LifecycleSchemaHashes.CONSUMER_ERROR);
        // And distinct from earlier lifecycle types.
        assertThat(LifecycleSchemaHashes.PRODUCER_REGISTERED)
                .isNotEqualTo(LifecycleSchemaHashes.SEGMENT_ROTATION);
        assertThat(LifecycleSchemaHashes.CONSUMER_ERROR)
                .isNotEqualTo(LifecycleSchemaHashes.NODE_TRUST_REVOKED);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
