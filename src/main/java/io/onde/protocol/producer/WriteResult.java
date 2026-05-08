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
package io.onde.protocol.producer;

import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.OndeEvent;

/**
 * Outcome of {@link ProducerContext#writeEvent(byte[], byte[])} when an idempotency token is
 * supplied. Either the event was newly written ({@link Written}) or the call was a duplicate of a
 * prior write under the same token and we returned the prior event's hash ({@link Deduplicated}).
 *
 * <p>This is the API shape mandated by invariant I3 — "If a producer uses an idempotency token T
 * for event E, no second event with token T is appended to the chain. The first event's hash is
 * returned."
 */
public sealed interface WriteResult permits WriteResult.Written, WriteResult.Deduplicated {

    /** The event hash returned from this call (always present, regardless of dedup). */
    EventHash eventHash();

    /** {@code true} iff this call appended a new event to the chain. */
    boolean wasWritten();

    /** A new event was written and committed. {@link #event()} is the just-emitted event. */
    record Written(OndeEvent event) implements WriteResult {
        @Override
        public EventHash eventHash() {
            return event.hash();
        }

        @Override
        public boolean wasWritten() {
            return true;
        }
    }

    /**
     * The token had already been used; the call did not append anything. {@link #eventHash()} is
     * the hash recorded against the original write of this token. The full {@link OndeEvent} is not
     * returned because it is not held in memory by the dedup index — callers needing the payload
     * should look up the event by hash via the read path.
     */
    record Deduplicated(EventHash existingHash) implements WriteResult {
        @Override
        public EventHash eventHash() {
            return existingHash;
        }

        @Override
        public boolean wasWritten() {
            return false;
        }
    }
}
