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

import io.onde.protocol.compromise.proto.KeyCompromisedEvent;
import io.onde.protocol.event.EventHash;
import java.util.Arrays;
import java.util.Objects;

/**
 * Immutable view of a declared key compromise (T19, prompt 04.03). Returned by {@link
 * KeyCompromiseRegistry#declare} and {@link KeyCompromiseRegistry#list}.
 *
 * <p>An event {@code e} is "in the compromise window" of this declaration when both:
 *
 * <ul>
 *   <li>{@code e.producerKeyFingerprint()} equals {@link #compromisedKeyFingerprint()}, and
 *   <li>{@code e.hlc()} is in the inclusive range {@code [suspectedFromHlc, suspectedUntilHlc]}.
 * </ul>
 *
 * <p>Both HLC bounds are inclusive per the prompt's explicit invariant ("Compromise window is
 * inclusive of boundaries"). {@link #covers(long, byte[])} encodes that contract.
 */
public record KeyCompromiseDeclaration(
        byte[] compromisedKeyFingerprint,
        long suspectedFromHlc,
        long suspectedUntilHlc,
        byte[] reportedBy,
        byte[] replacementKeyFingerprint) {

    public KeyCompromiseDeclaration {
        Objects.requireNonNull(compromisedKeyFingerprint, "compromisedKeyFingerprint");
        Objects.requireNonNull(reportedBy, "reportedBy");
        Objects.requireNonNull(replacementKeyFingerprint, "replacementKeyFingerprint");
        if (compromisedKeyFingerprint.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "compromisedKeyFingerprint must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + compromisedKeyFingerprint.length);
        }
        if (reportedBy.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "reportedBy must be " + EventHash.LENGTH + " bytes, got " + reportedBy.length);
        }
        if (replacementKeyFingerprint.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "replacementKeyFingerprint must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + replacementKeyFingerprint.length);
        }
        if (Arrays.equals(replacementKeyFingerprint, compromisedKeyFingerprint)) {
            throw new IllegalArgumentException(
                    "replacementKeyFingerprint must differ from compromisedKeyFingerprint");
        }
        if (suspectedFromHlc > suspectedUntilHlc) {
            throw new IllegalArgumentException(
                    "suspectedFromHlc ("
                            + suspectedFromHlc
                            + ") must not exceed suspectedUntilHlc ("
                            + suspectedUntilHlc
                            + ")");
        }
        compromisedKeyFingerprint = compromisedKeyFingerprint.clone();
        reportedBy = reportedBy.clone();
        replacementKeyFingerprint = replacementKeyFingerprint.clone();
    }

    /** Reconstruct a declaration from its decoded protobuf form. */
    public static KeyCompromiseDeclaration from(KeyCompromisedEvent event) {
        Objects.requireNonNull(event, "event");
        return new KeyCompromiseDeclaration(
                event.getCompromisedKeyFingerprint().toByteArray(),
                event.getSuspectedFrom(),
                event.getSuspectedUntil(),
                event.getReportedBy().toByteArray(),
                event.getReplacementKeyFingerprint().toByteArray());
    }

    /**
     * True iff an event whose envelope-level fingerprint is {@code eventKeyFingerprint} and whose
     * HLC is {@code eventHlc} falls inside this declaration's compromise window. The HLC range is
     * inclusive of both boundaries.
     */
    public boolean covers(long eventHlc, byte[] eventKeyFingerprint) {
        Objects.requireNonNull(eventKeyFingerprint, "eventKeyFingerprint");
        if (!Arrays.equals(eventKeyFingerprint, compromisedKeyFingerprint)) {
            return false;
        }
        return eventHlc >= suspectedFromHlc && eventHlc <= suspectedUntilHlc;
    }

    /**
     * True iff this declaration's window overlaps the inclusive HLC range {@code [rangeFromHlc,
     * rangeUntilHlc]}. Used by Onde Witness when deciding whether to embed a {@link
     * KeyCompromiseWarning} in a generated proof.
     */
    public boolean overlaps(long rangeFromHlc, long rangeUntilHlc) {
        if (rangeFromHlc > rangeUntilHlc) {
            throw new IllegalArgumentException(
                    "rangeFromHlc ("
                            + rangeFromHlc
                            + ") must not exceed rangeUntilHlc ("
                            + rangeUntilHlc
                            + ")");
        }
        return suspectedFromHlc <= rangeUntilHlc && suspectedUntilHlc >= rangeFromHlc;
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
        if (!(o instanceof KeyCompromiseDeclaration other)) return false;
        return suspectedFromHlc == other.suspectedFromHlc
                && suspectedUntilHlc == other.suspectedUntilHlc
                && Arrays.equals(compromisedKeyFingerprint, other.compromisedKeyFingerprint)
                && Arrays.equals(reportedBy, other.reportedBy)
                && Arrays.equals(replacementKeyFingerprint, other.replacementKeyFingerprint);
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(suspectedFromHlc);
        result = 31 * result + Long.hashCode(suspectedUntilHlc);
        result = 31 * result + Arrays.hashCode(compromisedKeyFingerprint);
        result = 31 * result + Arrays.hashCode(reportedBy);
        result = 31 * result + Arrays.hashCode(replacementKeyFingerprint);
        return result;
    }

    @Override
    public String toString() {
        return "KeyCompromiseDeclaration[key="
                + io.onde.protocol.crypto.KeyFingerprint.toHex(compromisedKeyFingerprint)
                + "..., from="
                + suspectedFromHlc
                + ", until="
                + suspectedUntilHlc
                + "]";
    }
}
