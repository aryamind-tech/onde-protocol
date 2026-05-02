/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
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
