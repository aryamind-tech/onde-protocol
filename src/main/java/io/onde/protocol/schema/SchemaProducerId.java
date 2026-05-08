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
package io.onde.protocol.schema;

import java.util.Objects;

/**
 * Naming convention for the reserved per-producer schema-registry chain (T26, prompt 04.01). Every
 * producer with id {@code X} has a sibling schema chain at {@code schemas/X} — stored as a normal
 * hash-chained chain through {@link io.onde.protocol.producer.ProducerContext}, just with a
 * different producerId. Consumers fetch from this chain when they encounter an event whose {@code
 * schema_hash} they have not yet cached.
 *
 * <p>The schema chain is itself a chain — same {@code OndeSegment} append, same {@code CasStore}
 * CAS, same {@code HashComputer} preimage, same {@code ChainVerifier} walk. Schema events are
 * simply data events whose payload bytes decode (with the {@code "OSP1"} magic guard) as one of the
 * {@code io.onde.protocol.schema.proto.SchemaEvent} records.
 *
 * <p>Mirrors {@link io.onde.protocol.lifecycle.LifecycleProducerId} — the same naming-prefix trick
 * that lets a reserved chain reuse every existing chain primitive without bespoke storage.
 */
public final class SchemaProducerId {

    /** Prefix that marks a producerId as a schema-registry chain. */
    public static final String PREFIX = "schemas/";

    private SchemaProducerId() {
        // utility class — not instantiable
    }

    /**
     * Compute the schema producerId for the given data {@code producerId}. Idempotent: if {@code
     * producerId} already begins with the schema prefix it is returned unchanged.
     *
     * @throws IllegalArgumentException if {@code producerId} is empty
     */
    public static String forProducer(String producerId) {
        Objects.requireNonNull(producerId, "producerId");
        if (producerId.isEmpty()) {
            throw new IllegalArgumentException("producerId must not be empty");
        }
        if (producerId.startsWith(PREFIX)) {
            return producerId;
        }
        return PREFIX + producerId;
    }

    /** True iff {@code producerId} names a schema chain (has the {@code schemas/} prefix). */
    public static boolean isSchemaChain(String producerId) {
        return producerId != null && producerId.startsWith(PREFIX);
    }

    /**
     * Strip the schema prefix to recover the underlying data producerId. Throws if {@code
     * producerId} is not a schema chain.
     */
    public static String dataProducerOf(String schemaProducerId) {
        Objects.requireNonNull(schemaProducerId, "schemaProducerId");
        if (!isSchemaChain(schemaProducerId)) {
            throw new IllegalArgumentException("not a schema chain: " + schemaProducerId);
        }
        return schemaProducerId.substring(PREFIX.length());
    }
}
