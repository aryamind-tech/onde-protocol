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
package io.onde.protocol.tag;

import java.util.Objects;

/**
 * Naming convention for the reserved per-producer tags chain (T17, prompt 04.02). Every producer
 * with id {@code X} has a sibling tags chain at {@code tags/X} — stored as a normal hash-chained
 * chain through {@link io.onde.protocol.producer.ProducerContext}, just with a different
 * producerId.
 *
 * <p>The tags chain is itself a chain — same {@code OndeSegment} append, same {@code CasStore} CAS,
 * same {@code HashComputer} preimage, same {@code ChainVerifier} walk. Tag events are simply data
 * events whose payload bytes decode (with the {@code "OTC1"} magic guard) as one of the {@code
 * io.onde.protocol.tag.proto.TagEvent} records.
 *
 * <p>Mirrors {@link io.onde.protocol.lifecycle.LifecycleProducerId} and {@link
 * io.onde.protocol.schema.SchemaProducerId} — the same naming-prefix trick that lets a reserved
 * chain reuse every existing chain primitive without bespoke storage.
 */
public final class TagProducerId {

    /** Prefix that marks a producerId as a tags chain. */
    public static final String PREFIX = "tags/";

    private TagProducerId() {
        // utility class — not instantiable
    }

    /**
     * Compute the tags producerId for the given data {@code producerId}. Idempotent: if {@code
     * producerId} already begins with the tags prefix it is returned unchanged.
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

    /** True iff {@code producerId} names a tags chain (has the {@code tags/} prefix). */
    public static boolean isTagChain(String producerId) {
        return producerId != null && producerId.startsWith(PREFIX);
    }

    /**
     * Strip the tags prefix to recover the underlying data producerId. Throws if {@code producerId}
     * is not a tags chain.
     */
    public static String dataProducerOf(String tagProducerId) {
        Objects.requireNonNull(tagProducerId, "tagProducerId");
        if (!isTagChain(tagProducerId)) {
            throw new IllegalArgumentException("not a tags chain: " + tagProducerId);
        }
        return tagProducerId.substring(PREFIX.length());
    }
}
