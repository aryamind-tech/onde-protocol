/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.protocol.schema;

/**
 * Thrown by {@link SchemaEvolutionValidator#validate} when a proposed schema breaks
 * backward-compatibility against its predecessor — the producer must amend the schema before
 * publishing, since once a schema event lands on the chain its bytes are immutable. This is the
 * "fail at publish, not at decode time" guarantee from the prompt.
 */
public class SchemaEvolutionException extends RuntimeException {

    public SchemaEvolutionException(String message) {
        super(message);
    }

    public SchemaEvolutionException(String message, Throwable cause) {
        super(message, cause);
    }
}
