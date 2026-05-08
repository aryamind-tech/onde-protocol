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
package io.onde.protocol.compound;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Unit-level tests for {@link CompoundEventCodec} primitives — the bounds check on {@code
 * merkleRoot} (week-3 audit fix, finding 3.1) plus the empty-input rejection.
 *
 * <p>End-to-end compound-write semantics are covered in the SDK module's {@code
 * CompoundEventAcceptanceTest}; this class exercises the static utility surface only.
 */
class CompoundEventCodecTest {

    @Test
    @DisplayName("merkleRoot rejects sub-event counts above MAX_SUBEVENT_COUNT")
    void merkleRootRejectsExcessiveSubEventCount() {
        List<byte[]> tooMany =
                IntStream.range(0, CompoundEventCodec.MAX_SUBEVENT_COUNT + 1)
                        .mapToObj(i -> sha256(("sub-" + i).getBytes()))
                        .toList();

        IllegalArgumentException ex =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> CompoundEventCodec.merkleRoot(tooMany));

        assertThat(ex.getMessage())
                .as("error message must name the limit so operators can triage")
                .contains("Compound exceeds maximum sub-event count")
                .contains(String.valueOf(CompoundEventCodec.MAX_SUBEVENT_COUNT))
                .contains(String.valueOf(tooMany.size()));
    }

    @Test
    @DisplayName("merkleRoot accepts exactly MAX_SUBEVENT_COUNT — boundary inclusive")
    void merkleRootAcceptsExactlyMaxCount() {
        List<byte[]> atLimit =
                IntStream.range(0, CompoundEventCodec.MAX_SUBEVENT_COUNT)
                        .mapToObj(i -> sha256(("sub-" + i).getBytes()))
                        .toList();

        byte[] root = CompoundEventCodec.merkleRoot(atLimit);
        assertThat(root).as("the boundary case must produce a valid 32-byte root").hasSize(32);
    }

    @Test
    @DisplayName("merkleRoot rejects empty input — encode() already refuses one too")
    void merkleRootRejectsEmptyInput() {
        assertThatThrownBy(() -> CompoundEventCodec.merkleRoot(List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("at least one entry");
    }

    @Test
    @DisplayName("merkleRoot rejects null input")
    void merkleRootRejectsNullInput() {
        assertThatThrownBy(() -> CompoundEventCodec.merkleRoot(null))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    @DisplayName("merkleRootMatches returns false on a malformed (empty) CompoundPayload")
    void merkleRootMatchesGracefulOnEmpty() {
        // A malformed compound with zero sub-events should be reported as not matching, not
        // throw. This preserves the predicate contract for callers (e.g., the SDK's
        // CompoundEvent.verifyMerkleRoot()) on tampered inputs.
        io.onde.protocol.compound.proto.CompoundPayload empty =
                io.onde.protocol.compound.proto.CompoundPayload.newBuilder().build();
        assertThat(CompoundEventCodec.merkleRootMatches(empty)).isFalse();
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
