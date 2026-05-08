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

import io.onde.protocol.event.EventHash;
import java.util.Arrays;
import java.util.Objects;

/**
 * Immutable receipt for a published schema (T26, prompt 04.01). Returned by {@link
 * SchemaRegistry#publish}, and carried (as {@code schemaHash}) on every event written by a producer
 * with this schema active.
 *
 * <p>The {@code schemaHash} is the canonical identity of a schema version; callers should compare
 * by hash, not by name. The {@code name} and {@code version} fields are diagnostic — useful in
 * dashboards and audit trails, but never load-bearing for identity.
 */
public record SchemaHandle(byte[] schemaHash, String name, long version) {

    public SchemaHandle {
        Objects.requireNonNull(schemaHash, "schemaHash");
        Objects.requireNonNull(name, "name");
        if (schemaHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "schemaHash must be " + EventHash.LENGTH + " bytes, got " + schemaHash.length);
        }
        if (name.isEmpty()) {
            throw new IllegalArgumentException("name must not be empty");
        }
        if (version <= 0) {
            throw new IllegalArgumentException("version must be positive, got " + version);
        }
        schemaHash = schemaHash.clone();
    }

    /**
     * Defensive-copy accessor — the canonical-record style elsewhere in onde-core (see {@link
     * io.onde.protocol.event.OndeEvent#schemaHash()}).
     */
    @Override
    public byte[] schemaHash() {
        return schemaHash.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof SchemaHandle other)) return false;
        return version == other.version
                && name.equals(other.name)
                && Arrays.equals(schemaHash, other.schemaHash);
    }

    @Override
    public int hashCode() {
        int result = Arrays.hashCode(schemaHash);
        result = 31 * result + name.hashCode();
        result = 31 * result + Long.hashCode(version);
        return result;
    }

    @Override
    public String toString() {
        return "SchemaHandle["
                + name
                + " v"
                + version
                + " hash="
                + new EventHash(schemaHash).toHex().substring(0, 16)
                + "...]";
    }
}
