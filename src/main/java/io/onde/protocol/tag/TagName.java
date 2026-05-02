/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.protocol.tag;

import java.util.regex.Pattern;

/**
 * Validation for tag names (T17, prompt 04.02). Tag names are operator-facing identifiers — they
 * appear in CLIs, dashboards, audit reports, and Onde Witness proofs — so the alphabet is
 * deliberately narrow:
 *
 * <ul>
 *   <li>length 1–{@link #MAX_LENGTH} characters
 *   <li>alphanumeric ({@code [A-Za-z0-9]}) and dash ({@code -}) only
 *   <li>must NOT start or end with a dash (avoids {@code -foo} ambiguity in CLI parsing)
 * </ul>
 *
 * <p>Rejecting unbounded or arbitrary character sets at the boundary prevents abuse — a
 * 100-MiB-named tag would still serialize but balloon the tag chain's payload bytes; a tag named
 * with a NUL byte would render in some terminals and not others, leading to display
 * inconsistencies.
 */
public final class TagName {

    /** Hard cap on tag name length, inclusive. */
    public static final int MAX_LENGTH = 64;

    private static final Pattern PATTERN =
            Pattern.compile(
                    "^[A-Za-z0-9](?:[A-Za-z0-9-]{0," + (MAX_LENGTH - 2) + "}[A-Za-z0-9])?$");

    private TagName() {
        // utility class — not instantiable
    }

    /**
     * Validate a tag name. Returns the name unchanged if valid.
     *
     * @throws IllegalArgumentException if the name violates length or character rules
     */
    public static String validate(String name) {
        if (name == null) {
            throw new IllegalArgumentException("tag name must not be null");
        }
        if (name.isEmpty()) {
            throw new IllegalArgumentException("tag name must not be empty");
        }
        if (name.length() > MAX_LENGTH) {
            throw new IllegalArgumentException(
                    "tag name exceeds maximum of "
                            + MAX_LENGTH
                            + " characters: got "
                            + name.length());
        }
        if (!PATTERN.matcher(name).matches()) {
            throw new IllegalArgumentException(
                    "tag name '"
                            + name
                            + "' contains invalid characters — only [A-Za-z0-9-] are allowed,"
                            + " and the name must not start or end with a dash");
        }
        return name;
    }

    /** True iff {@code name} would pass {@link #validate(String)}. */
    public static boolean isValid(String name) {
        try {
            validate(name);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
