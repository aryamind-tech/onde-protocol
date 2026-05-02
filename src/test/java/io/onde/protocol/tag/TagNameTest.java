/*
 * Copyright (c) 2026 The Onde Authors.
 * Licensed under the Apache License, Version 2.0.
 */
package io.onde.protocol.tag;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class TagNameTest {

    @Test
    @DisplayName("typical operator names accepted")
    void acceptsTypicalNames() {
        assertThatCode(() -> TagName.validate("year-end-2025")).doesNotThrowAnyException();
        assertThatCode(() -> TagName.validate("soc2-q3-2026")).doesNotThrowAnyException();
        assertThatCode(() -> TagName.validate("a")).doesNotThrowAnyException();
        assertThatCode(() -> TagName.validate("ABC123")).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("rejects null, empty, and oversize names")
    void rejectsBoundaries() {
        assertThatThrownBy(() -> TagName.validate(null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TagName.validate("")).isInstanceOf(IllegalArgumentException.class);
        String tooLong = "a".repeat(TagName.MAX_LENGTH + 1);
        assertThatThrownBy(() -> TagName.validate(tooLong))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(String.valueOf(TagName.MAX_LENGTH));
    }

    @Test
    @DisplayName("accepts exactly MAX_LENGTH characters — boundary inclusive")
    void boundaryInclusive() {
        String atLimit = "a".repeat(TagName.MAX_LENGTH);
        assertThatCode(() -> TagName.validate(atLimit)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("rejects spaces, slashes, dots, and other special chars")
    void rejectsSpecialChars() {
        assertThatThrownBy(() -> TagName.validate("year end"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TagName.validate("year/end"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TagName.validate("year.end"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TagName.validate("year:end"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TagName.validate("ünicode"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("rejects names that start or end with a dash")
    void rejectsDashEdges() {
        assertThatThrownBy(() -> TagName.validate("-year-end"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TagName.validate("year-end-"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TagName.validate("-"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("isValid is the boolean form of validate — no exception leak")
    void isValidIsBoolean() {
        assertThat(TagName.isValid("year-end-2025")).isTrue();
        assertThat(TagName.isValid("year end")).isFalse();
        assertThat(TagName.isValid(null)).isFalse();
    }
}
