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

/**
 * Thrown when a replicated event cannot be appended to a follower's chain. Failure modes:
 *
 * <ul>
 *   <li>The event's {@code parent_hash} does not match the follower's local head — the primary and
 *       follower have diverged. This is invariant I2's contract being enforced at the follower: the
 *       chain must be append-only and continuous.
 *   <li>The follower's CAS swap fails — another writer (which should not exist on a healthy
 *       follower) raced with us. Indicates the follower role is being violated.
 *   <li>The wire-stamped event {@code hash} does not match the SHA-256 recomputed from the
 *       canonical preimage — network corruption or a malicious producer. Surfaced via {@link
 *       HashMismatch}, a subclass so callers can route specifically (prompt 02.10, Gap D).
 * </ul>
 */
public class ReplicationException extends Exception {

    private static final long serialVersionUID = 1L;

    public ReplicationException(String message) {
        super(message);
    }

    /**
     * Specific subclass thrown when {@link io.onde.protocol.chain.HashComputer#computeHash} run on
     * the receive side differs from the wire-stamped {@code event.hash()}. Operators see these via
     * the {@code onde.replication.hash_mismatch.count} counter; the cause is either in-flight
     * network corruption (rare with TLS / gRPC framing) or a malicious upstream.
     */
    public static final class HashMismatch extends ReplicationException {

        private static final long serialVersionUID = 1L;

        public HashMismatch(String message) {
            super(message);
        }
    }
}
