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
package io.onde.protocol.lifecycle;

import java.util.Objects;

/**
 * Naming convention for the reserved per-producer lifecycle chain (T14 §23.1, prompt 03.04). Every
 * producer with id {@code X} has a sibling lifecycle chain at {@code lifecycle/X} — stored as a
 * normal hash-chained chain through {@link io.onde.protocol.producer.ProducerContext}, just with a
 * different producerId. Consumers and the framework subscribe to it automatically.
 *
 * <p>The lifecycle chain is itself a chain — same {@code OndeSegment} append, same {@code CasStore}
 * CAS, same {@code HashComputer} preimage, same {@code ChainVerifier} walk. Lifecycle events are
 * simply data events with payload bytes that decode as one of the {@code
 * io.onde.protocol.lifecycle.proto.LifecycleEvent} variants.
 */
public final class LifecycleProducerId {

    /** Prefix that marks a producerId as a lifecycle chain. */
    public static final String PREFIX = "lifecycle/";

    private LifecycleProducerId() {
        // utility class — not instantiable
    }

    /**
     * Compute the lifecycle producerId for the given data {@code producerId}. Idempotent: if {@code
     * producerId} already begins with the lifecycle prefix it is returned unchanged.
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

    /** True iff {@code producerId} names a lifecycle chain (has the {@code lifecycle/} prefix). */
    public static boolean isLifecycleChain(String producerId) {
        return producerId != null && producerId.startsWith(PREFIX);
    }

    /**
     * Strip the lifecycle prefix to recover the underlying data producerId. Throws if {@code
     * producerId} is not a lifecycle chain.
     */
    public static String dataProducerOf(String lifecycleProducerId) {
        Objects.requireNonNull(lifecycleProducerId, "lifecycleProducerId");
        if (!isLifecycleChain(lifecycleProducerId)) {
            throw new IllegalArgumentException("not a lifecycle chain: " + lifecycleProducerId);
        }
        return lifecycleProducerId.substring(PREFIX.length());
    }
}
