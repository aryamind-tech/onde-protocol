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

/**
 * Thrown by {@link SchemaEvolutionValidator#validate} when a proposed schema breaks
 * backward-compatibility against its predecessor — the producer must amend the schema before
 * publishing, since once a schema event lands on the chain its bytes are immutable. This is the
 * "fail at publish, not at decode time" guarantee from the prompt.
 */
public class SchemaEvolutionException extends RuntimeException {

    public SchemaEvolutionException(String message) {
        super(message);
    }

    public SchemaEvolutionException(String message, Throwable cause) {
        super(message, cause);
    }
}
