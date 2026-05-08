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
package io.onde.protocol.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.HexFormat;
import java.util.Objects;

/**
 * SHA-256 fingerprint of an ECDSA public key, used as the {@code key_fingerprint} field in {@code
 * .owp} proof files (T30) and as the short identifier shown in {@code OndePulse} dashboards and CLI
 * output.
 */
public final class KeyFingerprint {

    /** Length in characters of the short display form returned by {@link #toHex(byte[])}. */
    public static final int SHORT_HEX_LENGTH = 16;

    private static final HexFormat HEX = HexFormat.of();
    private static final int SHORT_HEX_BYTES = SHORT_HEX_LENGTH / 2;

    private KeyFingerprint() {}

    /**
     * @return SHA-256 of the X.509 {@code SubjectPublicKeyInfo} DER encoding (32 bytes)
     */
    public static byte[] fingerprint(PublicKey key) {
        Objects.requireNonNull(key, "key");
        byte[] der = key.getEncoded();
        if (der == null) {
            throw new IllegalArgumentException(
                    "PublicKey of " + key.getAlgorithm() + " has no DER encoding");
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(der);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in this JRE", e);
        }
    }

    /**
     * Short {@value SHORT_HEX_LENGTH}-character hex representation of the fingerprint — the first
     * {@value SHORT_HEX_BYTES} bytes formatted as lowercase hex. Suitable for dashboards and log
     * lines where the full 64-character form is too long.
     */
    public static String toHex(byte[] fingerprint) {
        Objects.requireNonNull(fingerprint, "fingerprint");
        if (fingerprint.length < SHORT_HEX_BYTES) {
            throw new IllegalArgumentException(
                    "fingerprint must be at least "
                            + SHORT_HEX_BYTES
                            + " bytes, got "
                            + fingerprint.length);
        }
        return HEX.formatHex(fingerprint, 0, SHORT_HEX_BYTES);
    }

    /** Full 64-character hex representation of the entire SHA-256 fingerprint. */
    public static String toFullHex(byte[] fingerprint) {
        return HEX.formatHex(Objects.requireNonNull(fingerprint, "fingerprint"));
    }

    /** Convenience: {@code toHex(fingerprint(key))}. */
    public static String shortHex(PublicKey key) {
        return toHex(fingerprint(key));
    }
}
