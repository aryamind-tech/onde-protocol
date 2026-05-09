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
package io.onde.protocol.event;

/**
 * Multi-party signing mode of an {@link OndeEvent} (D49.1, D49.2). The on-wire encoding is a single
 * byte (the {@code multi_party_indicator}) inserted into the canonical preimage immediately after
 * {@code producer_key_fingerprint} when the mode is anything other than {@link #NONE}. When the
 * mode is {@link #NONE}, NO indicator byte is present and the preimage is byte-identical to the
 * v3.0.7 §3.3 layout — D43.5 byte-identity commitment preserved.
 *
 * <p>See {@code SPEC_DECISIONS.md} D49.3 for the full preimage extension and D49.5 for the
 * verifier's per-mode behaviour.
 */
public enum MultiPartyMode {
    /**
     * Single-party event. Exactly one signer ({@code producer_key_fingerprint}), exactly one
     * signature ({@code producer_signature}). The canonical preimage is the v3.0.7 §3.3 layout
     * with NO multi-party block at all — byte-identical to legacy events.
     */
    NONE((byte) 0x00),

    /**
     * Multi-required-all. The event is signed by the primary signer plus every additional signer in
     * {@link OndeEvent#additionalSigners()}; verification requires ALL signatures to validate. The
     * preimage carries indicator byte {@code 0x01}.
     */
    REQUIRED_ALL((byte) 0x01),

    /**
     * Threshold (M-of-N). The event is potentially signable by the primary signer plus every
     * additional signer in {@link OndeEvent#additionalSigners()}; verification requires at least
     * {@link OndeEvent#thresholdRequired()} valid signatures from that set, each from a distinct
     * signer. The preimage carries indicator byte {@code 0x02} followed by a 4-byte
     * threshold_required value.
     */
    THRESHOLD((byte) 0x02);

    private final byte indicator;

    MultiPartyMode(byte indicator) {
        this.indicator = indicator;
    }

    /** The on-wire indicator byte for this mode. */
    public byte indicator() {
        return indicator;
    }

    /** Decode a wire indicator byte. Throws on unknown values. */
    public static MultiPartyMode fromIndicator(byte b) {
        for (MultiPartyMode m : values()) {
            if (m.indicator == b) {
                return m;
            }
        }
        throw new IllegalArgumentException(
                "Unknown multi_party_indicator byte: 0x"
                        + String.format("%02x", b & 0xff));
    }
}
