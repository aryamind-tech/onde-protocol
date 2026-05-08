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

import io.onde.protocol.event.EventHash;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Immutable reference to externally-stored content (PM.01, spec v2.4). Producers attach a {@code
 * ContentRef} to an event when the payload is large, lives in customer storage, or must not flow
 * through Onde for sovereignty reasons.
 *
 * <p>This is the Java view of {@code io.onde.protocol.content.proto.ContentRef}. The proto stays
 * the wire format; this record is the convenient builder/inspection type used in producer and
 * verifier code paths.
 */
public record ContentRef(String uri, byte[] contentHash, long contentSize, String contentType) {

    /** Maximum byte size accepted in a ref (1 TiB). Above this, the ref is rejected. */
    public static final long MAX_CONTENT_SIZE = 1L << 40;

    public ContentRef {
        Objects.requireNonNull(uri, "uri");
        Objects.requireNonNull(contentHash, "contentHash");
        Objects.requireNonNull(contentType, "contentType");
        if (uri.isEmpty()) {
            throw new IllegalArgumentException("uri must not be empty");
        }
        try {
            URI parsed = new URI(uri);
            if (parsed.getScheme() == null) {
                throw new IllegalArgumentException("uri must include a scheme: " + uri);
            }
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("uri is not RFC 3986 compliant: " + uri, e);
        }
        if (contentHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "contentHash must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + contentHash.length);
        }
        if (contentSize < 0L) {
            throw new IllegalArgumentException(
                    "contentSize must be non-negative, got " + contentSize);
        }
        if (contentSize > MAX_CONTENT_SIZE) {
            throw new IllegalArgumentException(
                    "contentSize exceeds maximum of "
                            + MAX_CONTENT_SIZE
                            + " bytes, got "
                            + contentSize);
        }
        contentHash = contentHash.clone();
    }

    @Override
    public byte[] contentHash() {
        return contentHash.clone();
    }

    /** URI scheme in lowercase (e.g., {@code "s3"}, {@code "https"}, {@code "file"}). */
    public String scheme() {
        try {
            String s = new URI(uri).getScheme();
            return s == null ? "" : s.toLowerCase();
        } catch (URISyntaxException e) {
            // Constructor rejects malformed URIs, so this branch is unreachable.
            throw new IllegalStateException(
                    "internal: previously-validated URI failed to parse", e);
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ContentRef other)) return false;
        return contentSize == other.contentSize
                && uri.equals(other.uri)
                && Arrays.equals(contentHash, other.contentHash)
                && contentType.equals(other.contentType);
    }

    @Override
    public int hashCode() {
        int h = uri.hashCode();
        h = 31 * h + Arrays.hashCode(contentHash);
        h = 31 * h + Long.hashCode(contentSize);
        h = 31 * h + contentType.hashCode();
        return h;
    }

    @Override
    public String toString() {
        return "ContentRef[uri="
                + uri
                + ", size="
                + contentSize
                + ", type="
                + contentType
                + ", hash="
                + java.util.HexFormat.of()
                        .formatHex(contentHash, 0, Math.min(8, contentHash.length))
                + "...]";
    }
}
