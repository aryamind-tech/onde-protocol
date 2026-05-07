/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.protocol.content;

/**
 * Whether an {@link io.onde.protocol.event.OndeEvent} carries its payload inline or by reference to
 * externally-stored content (PM.01, spec v2.4).
 *
 * <p>Mode is recovered from the event's {@code schema_hash}: events with {@link
 * ContentRefSchema#SCHEMA_HASH} carry a {@link ContentRef} encoded into the payload bytes; all
 * other events are inline. Both forms hash through the same {@link
 * io.onde.protocol.chain.HashComputer} preimage layout — only the meaning of the payload bytes
 * differs. Because {@code schema_hash} is in the preimage and the preimage is signed, an attacker
 * cannot flip mode without invalidating the producer signature.
 */
public enum PayloadMode {
    /** Payload is the application's content bytes. Default for events constructed without a ref. */
    INLINE,

    /**
     * Payload is a {@link ContentRef} encoded with magic prefix {@link ContentRefCodec#MAGIC}.
     * Content lives in customer-controlled storage; the chain binds the reference, not the bytes.
     */
    BY_REFERENCE
}
