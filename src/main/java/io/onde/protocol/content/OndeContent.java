/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.protocol.content;

import io.onde.protocol.event.OndeEvent;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * Content helpers for the by-reference payload mode (PM.01, spec v2.4). Application code that wants
 * to attach a {@link ContentRef} to an event computes the content hash with {@link
 * #hash(InputStream)}, then hands the resulting digest to the SDK builder.
 *
 * <p>The SDK does NOT fetch and hash content automatically. Customer storage is authoritative —
 * only the application knows how to read its own content stores. {@link OndeContent} is the
 * convenience for the common case where the bytes are streamable in-process.
 */
public final class OndeContent {

    private static final int BUFFER_SIZE = 64 * 1024;

    private OndeContent() {}

    /**
     * Stream-hash {@code in} with SHA-256 and return the 32-byte digest. The stream is not closed —
     * callers manage their own lifecycle.
     */
    public static byte[] hash(InputStream in) throws IOException {
        Objects.requireNonNull(in, "in");
        MessageDigest sha256;
        try {
            sha256 = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in this JRE", e);
        }
        byte[] buf = new byte[BUFFER_SIZE];
        int n;
        while ((n = in.read(buf)) > 0) {
            sha256.update(buf, 0, n);
        }
        return sha256.digest();
    }

    /** Convenience: SHA-256 of a byte array. */
    public static byte[] hash(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in this JRE", e);
        }
    }

    /**
     * Returns the {@link PayloadMode} of {@code event} by inspecting its {@code schema_hash}. An
     * event that declares {@link ContentRefSchema#SCHEMA_HASH} is by-reference; everything else is
     * inline.
     */
    public static PayloadMode payloadMode(OndeEvent event) {
        Objects.requireNonNull(event, "event");
        return ContentRefSchema.matches(event.schemaHash())
                ? PayloadMode.BY_REFERENCE
                : PayloadMode.INLINE;
    }

    /**
     * If {@code event} is a by-reference event, decode and return its {@link ContentRef}; otherwise
     * return {@code null}. Throws {@link IllegalArgumentException} if the event claims by-reference
     * mode but the payload bytes are malformed.
     */
    public static ContentRef contentRef(OndeEvent event) {
        Objects.requireNonNull(event, "event");
        if (payloadMode(event) != PayloadMode.BY_REFERENCE) {
            return null;
        }
        return ContentRefCodec.decode(event.payload());
    }
}
