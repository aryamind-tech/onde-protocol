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
package io.onde.protocol.compromise;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.onde.protocol.event.EventHash;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class KeyCompromiseDeclarationTest {

    private static byte[] fp(byte fill) {
        byte[] out = new byte[EventHash.LENGTH];
        java.util.Arrays.fill(out, fill);
        return out;
    }

    @Test
    @DisplayName("covers — boundary HLCs are inclusive on both sides")
    void boundariesInclusive() {
        KeyCompromiseDeclaration d =
                new KeyCompromiseDeclaration(fp((byte) 1), 100L, 200L, fp((byte) 2), fp((byte) 3));
        // Lower boundary (inclusive).
        assertThat(d.covers(100L, fp((byte) 1))).isTrue();
        // Upper boundary (inclusive).
        assertThat(d.covers(200L, fp((byte) 1))).isTrue();
        // Inside.
        assertThat(d.covers(150L, fp((byte) 1))).isTrue();
        // Outside (just below / above).
        assertThat(d.covers(99L, fp((byte) 1))).isFalse();
        assertThat(d.covers(201L, fp((byte) 1))).isFalse();
    }

    @Test
    @DisplayName("covers — different fingerprint never matches even inside the window")
    void fingerprintMustMatch() {
        KeyCompromiseDeclaration d =
                new KeyCompromiseDeclaration(fp((byte) 1), 0L, 1000L, fp((byte) 2), fp((byte) 3));
        assertThat(d.covers(500L, fp((byte) 9))).isFalse();
    }

    @Test
    @DisplayName("overlaps — touching ranges count as overlapping (inclusive boundaries)")
    void overlapsBoundaries() {
        KeyCompromiseDeclaration d =
                new KeyCompromiseDeclaration(fp((byte) 1), 100L, 200L, fp((byte) 2), fp((byte) 3));
        // Range exactly meeting at upper boundary.
        assertThat(d.overlaps(200L, 300L)).isTrue();
        // Range exactly meeting at lower boundary.
        assertThat(d.overlaps(0L, 100L)).isTrue();
        // Range straddling the entire window.
        assertThat(d.overlaps(0L, 999L)).isTrue();
        // Range strictly before.
        assertThat(d.overlaps(0L, 99L)).isFalse();
        // Range strictly after.
        assertThat(d.overlaps(201L, 999L)).isFalse();
    }

    @Test
    @DisplayName("constructor rejects same fingerprint for compromised + replacement")
    void rejectsSelfReplacement() {
        byte[] same = fp((byte) 7);
        assertThatThrownBy(() -> new KeyCompromiseDeclaration(same, 0L, 1L, fp((byte) 8), same))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("replacementKeyFingerprint");
    }

    @Test
    @DisplayName("constructor rejects negatively oriented window")
    void rejectsBackwardsWindow() {
        assertThatThrownBy(
                        () ->
                                new KeyCompromiseDeclaration(
                                        fp((byte) 1), 200L, 100L, fp((byte) 2), fp((byte) 3)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("byte-array accessors return defensive copies")
    void defensiveCopies() {
        byte[] compromised = fp((byte) 1);
        byte[] reporter = fp((byte) 2);
        byte[] replacement = fp((byte) 3);
        KeyCompromiseDeclaration d =
                new KeyCompromiseDeclaration(compromised, 0L, 1L, reporter, replacement);
        // Mutate caller's arrays — the declaration must not see the mutation.
        compromised[0] = (byte) 0xFF;
        reporter[0] = (byte) 0xFF;
        replacement[0] = (byte) 0xFF;
        assertThat(d.compromisedKeyFingerprint()[0]).isEqualTo((byte) 1);
        assertThat(d.reportedBy()[0]).isEqualTo((byte) 2);
        assertThat(d.replacementKeyFingerprint()[0]).isEqualTo((byte) 3);
        // Mutate accessor's return — also must not affect the record's state.
        d.compromisedKeyFingerprint()[0] = (byte) 0xEE;
        assertThat(d.compromisedKeyFingerprint()[0]).isEqualTo((byte) 1);
    }
}
