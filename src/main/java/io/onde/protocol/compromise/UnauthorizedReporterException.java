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

/**
 * Thrown by {@link KeyCompromiseRegistry#declare} when the {@code reportedBy} fingerprint on the
 * payload does not match the chain's signing-key fingerprint. The chain entry's ECDSA signature is
 * the authoritative attribution; rejecting a mismatch prevents a writer from claiming to be a
 * different reporter than the one whose key actually signed the OndeEvent envelope.
 *
 * <p>Concretely: the producer self-reports from its own (post-rotation) chain context, in which
 * case {@code reportedBy == producerKeyFingerprint}; or a designated authority writes from its own
 * chain context, in which case {@code reportedBy == authorityKeyFingerprint}. Anything else is
 * rejected — see the prompt's "Don't allow key.compromised events without authority signature"
 * anti-pattern.
 */
public class UnauthorizedReporterException extends RuntimeException {

    public UnauthorizedReporterException(String message) {
        super(message);
    }
}
