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
