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
