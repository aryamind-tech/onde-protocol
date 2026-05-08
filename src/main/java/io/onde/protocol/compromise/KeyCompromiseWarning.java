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

import io.onde.protocol.event.EventHash;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Block embedded in an {@code .owp} proof when one or more events in the proof's HLC range fall
 * inside a declared key-compromise window (T19, prompt 04.03). One warning per overlapping {@link
 * KeyCompromiseDeclaration}; if multiple compromises affect the same proof range, multiple warnings
 * are embedded.
 *
 * <p>Onde Witness is expected to render this to the verifying user as: <em>"Events in HLC range X
 * have chain integrity but suspect authenticity due to declared key compromise of fingerprint
 * Y."</em>
 *
 * <h2>What this warning says — and does not say</h2>
 *
 * <p>Hash chain integrity remains <strong>VERIFIED</strong> for events inside the window. The
 * SHA-256 chain proves nobody modified events after-the-fact: an attacker who later acquired the
 * key cannot retroactively alter history without breaking every subsequent hash. What the warning
 * <em>does</em> declare is that {@code affectedEvents} have
 * <strong>AUTHENTICITY_UNVERIFIED</strong> status — at the time of writing, an attacker holding the
 * compromised key could have forged those entries with valid signatures, so we can no longer be
 * certain the named producer actually emitted them.
 */
public record KeyCompromiseWarning(
        byte[] compromisedKeyFingerprint,
        long suspectedFromHlc,
        long suspectedUntilHlc,
        byte[] reportedBy,
        byte[] replacementKeyFingerprint,
        List<EventHash> affectedEvents) {

    public KeyCompromiseWarning {
        Objects.requireNonNull(compromisedKeyFingerprint, "compromisedKeyFingerprint");
        Objects.requireNonNull(reportedBy, "reportedBy");
        Objects.requireNonNull(replacementKeyFingerprint, "replacementKeyFingerprint");
        Objects.requireNonNull(affectedEvents, "affectedEvents");
        if (compromisedKeyFingerprint.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "compromisedKeyFingerprint must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + compromisedKeyFingerprint.length);
        }
        compromisedKeyFingerprint = compromisedKeyFingerprint.clone();
        reportedBy = reportedBy.clone();
        replacementKeyFingerprint = replacementKeyFingerprint.clone();
        affectedEvents = List.copyOf(affectedEvents);
    }

    /** Build a warning from a declaration plus the events it affected. */
    public static KeyCompromiseWarning of(
            KeyCompromiseDeclaration declaration, List<EventHash> affectedEvents) {
        Objects.requireNonNull(declaration, "declaration");
        return new KeyCompromiseWarning(
                declaration.compromisedKeyFingerprint(),
                declaration.suspectedFromHlc(),
                declaration.suspectedUntilHlc(),
                declaration.reportedBy(),
                declaration.replacementKeyFingerprint(),
                affectedEvents);
    }

    @Override
    public byte[] compromisedKeyFingerprint() {
        return compromisedKeyFingerprint.clone();
    }

    @Override
    public byte[] reportedBy() {
        return reportedBy.clone();
    }

    @Override
    public byte[] replacementKeyFingerprint() {
        return replacementKeyFingerprint.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof KeyCompromiseWarning other)) return false;
        return suspectedFromHlc == other.suspectedFromHlc
                && suspectedUntilHlc == other.suspectedUntilHlc
                && Arrays.equals(compromisedKeyFingerprint, other.compromisedKeyFingerprint)
                && Arrays.equals(reportedBy, other.reportedBy)
                && Arrays.equals(replacementKeyFingerprint, other.replacementKeyFingerprint)
                && affectedEvents.equals(other.affectedEvents);
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(suspectedFromHlc);
        result = 31 * result + Long.hashCode(suspectedUntilHlc);
        result = 31 * result + Arrays.hashCode(compromisedKeyFingerprint);
        result = 31 * result + Arrays.hashCode(reportedBy);
        result = 31 * result + Arrays.hashCode(replacementKeyFingerprint);
        result = 31 * result + affectedEvents.hashCode();
        return result;
    }

    @Override
    public String toString() {
        return "KeyCompromiseWarning[key="
                + io.onde.protocol.crypto.KeyFingerprint.toHex(compromisedKeyFingerprint)
                + "..., from="
                + suspectedFromHlc
                + ", until="
                + suspectedUntilHlc
                + ", affected="
                + affectedEvents.size()
                + "]";
    }
}
