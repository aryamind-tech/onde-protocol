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

import java.util.Objects;

/**
 * Naming convention for the reserved per-producer key-compromise chain (T19, prompt 04.03). Every
 * producer with id {@code X} has a sibling compromise chain at {@code compromise/X} — stored as a
 * normal hash-chained chain through {@link io.onde.protocol.producer.ProducerContext}, just with a
 * different producerId. Onde Witness scans this chain when generating a proof to detect overlap
 * between the proof's HLC range and any declared key-compromise window.
 *
 * <p>The compromise chain is itself a chain — same {@code OndeSegment} append, same {@code
 * CasStore} CAS, same {@code HashComputer} preimage, same {@code ChainVerifier} walk.
 * Key-compromise events are simply data events whose payload bytes decode (with the {@code "OKC1"}
 * magic guard) as one of the {@code io.onde.protocol.compromise.proto.KeyCompromisedEvent} records.
 *
 * <p>Mirrors {@link io.onde.protocol.lifecycle.LifecycleProducerId}, {@link
 * io.onde.protocol.schema.SchemaProducerId}, and {@link io.onde.protocol.tag.TagProducerId} — the
 * same naming-prefix trick that lets a reserved chain reuse every existing chain primitive without
 * bespoke storage.
 */
public final class KeyCompromiseProducerId {

    /** Prefix that marks a producerId as a compromise chain. */
    public static final String PREFIX = "compromise/";

    private KeyCompromiseProducerId() {
        // utility class — not instantiable
    }

    /**
     * Compute the compromise producerId for the given data {@code producerId}. Idempotent: if
     * {@code producerId} already begins with the compromise prefix it is returned unchanged.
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

    /**
     * True iff {@code producerId} names a compromise chain (has the {@code compromise/} prefix).
     */
    public static boolean isCompromiseChain(String producerId) {
        return producerId != null && producerId.startsWith(PREFIX);
    }

    /**
     * Strip the compromise prefix to recover the underlying data producerId. Throws if {@code
     * producerId} is not a compromise chain.
     */
    public static String dataProducerOf(String compromiseProducerId) {
        Objects.requireNonNull(compromiseProducerId, "compromiseProducerId");
        if (!isCompromiseChain(compromiseProducerId)) {
            throw new IllegalArgumentException("not a compromise chain: " + compromiseProducerId);
        }
        return compromiseProducerId.substring(PREFIX.length());
    }
}
