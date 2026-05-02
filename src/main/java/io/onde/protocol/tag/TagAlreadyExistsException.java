/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.protocol.tag;

/**
 * Thrown by {@link TagRegistry#create} when a tag with the same name already exists on the
 * producer's tags chain. Tags are immutable — the operator must pick a different name (e.g. {@code
 * year-end-2025-corrected}) to record a correction.
 */
public class TagAlreadyExistsException extends RuntimeException {

    public TagAlreadyExistsException(String message) {
        super(message);
    }
}
