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

import io.onde.protocol.event.EventHash;
import io.onde.protocol.tag.proto.TagEvent;
import java.util.Arrays;
import java.util.Objects;

/**
 * Immutable view of a created tag (T17, prompt 04.02). Returned by {@link
 * TagRegistry#create(String, String, EventHash, String)} and {@link TagRegistry#lookup(String)}.
 *
 * <p>Tag immutability is by construction: the underlying {@link TagEvent} is on a hash-chained Onde
 * chain, and updating a "tag" is forbidden — operators publish a new tag with a new name to record
 * a correction. {@link OndeTag#equals(Object)} compares by full content; tag identity in day-to-day
 * use is the (producerId, name) pair, not the EventHash of the tag event itself.
 */
public record OndeTag(
        String name, String targetChain, EventHash targetHash, String note, byte[] signedBy) {

    public OndeTag {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(targetChain, "targetChain");
        Objects.requireNonNull(targetHash, "targetHash");
        Objects.requireNonNull(signedBy, "signedBy");
        Objects.requireNonNull(note, "note");
        TagName.validate(name);
        if (targetChain.isEmpty()) {
            throw new IllegalArgumentException("targetChain must not be empty");
        }
        if (signedBy.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "signedBy must be " + EventHash.LENGTH + " bytes, got " + signedBy.length);
        }
        signedBy = signedBy.clone();
    }

    /** Reconstruct an {@code OndeTag} from a decoded {@link TagEvent}. */
    public static OndeTag from(TagEvent event) {
        Objects.requireNonNull(event, "event");
        return new OndeTag(
                event.getName(),
                event.getTargetChain(),
                new EventHash(event.getTargetHash().toByteArray()),
                event.getNote(),
                event.getSignedBy().toByteArray());
    }

    /** Defensive-copy accessor — same convention as {@link io.onde.protocol.event.OndeEvent}. */
    @Override
    public byte[] signedBy() {
        return signedBy.clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof OndeTag other)) return false;
        return name.equals(other.name)
                && targetChain.equals(other.targetChain)
                && targetHash.equals(other.targetHash)
                && note.equals(other.note)
                && Arrays.equals(signedBy, other.signedBy);
    }

    @Override
    public int hashCode() {
        int result = name.hashCode();
        result = 31 * result + targetChain.hashCode();
        result = 31 * result + targetHash.hashCode();
        result = 31 * result + note.hashCode();
        result = 31 * result + Arrays.hashCode(signedBy);
        return result;
    }

    @Override
    public String toString() {
        return "OndeTag["
                + name
                + " → "
                + targetChain
                + "@"
                + targetHash.toHex().substring(0, 16)
                + "...]";
    }
}
