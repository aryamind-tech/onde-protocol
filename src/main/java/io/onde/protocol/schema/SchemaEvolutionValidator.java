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

import com.google.protobuf.DescriptorProtos.DescriptorProto;
import com.google.protobuf.DescriptorProtos.FieldDescriptorProto;
import com.google.protobuf.DescriptorProtos.FileDescriptorProto;
import com.google.protobuf.InvalidProtocolBufferException;
import java.util.HashMap;
import java.util.Map;

/**
 * Enforces backward-compatibility rules when a producer publishes a new schema version (T26, prompt
 * 04.01). The {@code .owp} file written today must remain decodable by tomorrow's consumer — and
 * tomorrow's events must remain decodable by today's consumer (graceful degradation on unknown
 * fields, never a hard failure on a removed one).
 *
 * <h2>Rules enforced</h2>
 *
 * For each message type that exists in the previous version, this validator rejects:
 *
 * <ul>
 *   <li><strong>Removed fields</strong> — a field number present before is missing now. Old events
 *       referenced this field; deleting it would silently drop data on decode.
 *   <li><strong>Type changes</strong> — same field number, different wire type or message type. Old
 *       events encoded this field with the old type; the new descriptor would mis-decode the bytes.
 *   <li><strong>Field renames on the same number</strong> — proto3 wire-compatibility uses the
 *       field number, but generated-code consumers (DynamicMessage by name, codegen by Java field
 *       name) would silently miss the value. Treat as a breaking change.
 *   <li><strong>Removed message types</strong> — a {@code message Foo} present before is missing
 *       now. Same rationale as removed fields.
 * </ul>
 *
 * <p>Allowed (no validation error):
 *
 * <ul>
 *   <li><strong>Added fields</strong> — new field numbers, including required-style migrations
 *       expressed as new optional fields.
 *   <li><strong>Added message types</strong> — new {@code message Foo} entries.
 *   <li><strong>Added enum values</strong> — proto3 enums are open by default.
 * </ul>
 *
 * <p>This is the "<strong>linter will catch, runtime will warn</strong>" half of the prompt's spec:
 * at publish-time we hard-fail on breaking changes; at decode-time the consumer can still see
 * warnings via unknown-field handling, but the chain is guaranteed not to contain a published
 * breaking change.
 */
public final class SchemaEvolutionValidator {

    private SchemaEvolutionValidator() {
        // utility class — not instantiable
    }

    /**
     * Validate that {@code newProtoBytes} is a backward-compatible evolution of {@code
     * oldProtoBytes}. {@code oldProtoBytes} may be empty / null to skip validation (the first
     * version on the chain has nothing to compare against).
     *
     * @throws SchemaEvolutionException if a backward-incompatible change is detected
     * @throws SchemaEvolutionException if either set of bytes is not a valid {@code
     *     FileDescriptorProto}
     */
    public static void validate(byte[] oldProtoBytes, byte[] newProtoBytes) {
        if (newProtoBytes == null || newProtoBytes.length == 0) {
            throw new SchemaEvolutionException("new schema proto_bytes must not be empty");
        }
        FileDescriptorProto newProto = parseOrThrow(newProtoBytes, "new");
        if (oldProtoBytes == null || oldProtoBytes.length == 0) {
            // First version on the chain — only structural validity check.
            return;
        }
        FileDescriptorProto oldProto = parseOrThrow(oldProtoBytes, "old");

        Map<String, DescriptorProto> oldMessages = indexByName(oldProto);
        Map<String, DescriptorProto> newMessages = indexByName(newProto);

        for (Map.Entry<String, DescriptorProto> entry : oldMessages.entrySet()) {
            String messageName = entry.getKey();
            DescriptorProto oldMessage = entry.getValue();
            DescriptorProto newMessage = newMessages.get(messageName);
            if (newMessage == null) {
                throw new SchemaEvolutionException(
                        "breaking change: message '"
                                + messageName
                                + "' was removed. Old events reference this type — removing it"
                                + " would render them undecodable.");
            }
            validateFields(messageName, oldMessage, newMessage);
        }
    }

    private static void validateFields(
            String messageName, DescriptorProto oldMessage, DescriptorProto newMessage) {
        Map<Integer, FieldDescriptorProto> oldFields = indexFieldsByNumber(oldMessage);
        Map<Integer, FieldDescriptorProto> newFields = indexFieldsByNumber(newMessage);

        for (Map.Entry<Integer, FieldDescriptorProto> entry : oldFields.entrySet()) {
            int fieldNumber = entry.getKey();
            FieldDescriptorProto oldField = entry.getValue();
            FieldDescriptorProto newField = newFields.get(fieldNumber);
            if (newField == null) {
                throw new SchemaEvolutionException(
                        "breaking change: field '"
                                + oldField.getName()
                                + "' (number "
                                + fieldNumber
                                + ") was removed from message '"
                                + messageName
                                + "'. Old events encoded this field number; removing it"
                                + " would silently drop data on decode.");
            }
            if (!oldField.getName().equals(newField.getName())) {
                throw new SchemaEvolutionException(
                        "breaking change: field number "
                                + fieldNumber
                                + " in message '"
                                + messageName
                                + "' was renamed from '"
                                + oldField.getName()
                                + "' to '"
                                + newField.getName()
                                + "'. Wire-compatibility holds, but DynamicMessage and codegen"
                                + " consumers look up by name and would silently miss the value.");
            }
            if (oldField.getType() != newField.getType()) {
                throw new SchemaEvolutionException(
                        "breaking change: field '"
                                + oldField.getName()
                                + "' (number "
                                + fieldNumber
                                + ") in message '"
                                + messageName
                                + "' changed type from "
                                + oldField.getType()
                                + " to "
                                + newField.getType()
                                + ". Old events encoded this field with the old wire type;"
                                + " the new descriptor would mis-decode the bytes.");
            }
            if (!oldField.getTypeName().equals(newField.getTypeName())) {
                throw new SchemaEvolutionException(
                        "breaking change: field '"
                                + oldField.getName()
                                + "' (number "
                                + fieldNumber
                                + ") in message '"
                                + messageName
                                + "' changed message/enum type from '"
                                + oldField.getTypeName()
                                + "' to '"
                                + newField.getTypeName()
                                + "'.");
            }
            if (oldField.getLabel() != newField.getLabel()) {
                throw new SchemaEvolutionException(
                        "breaking change: field '"
                                + oldField.getName()
                                + "' (number "
                                + fieldNumber
                                + ") in message '"
                                + messageName
                                + "' changed label from "
                                + oldField.getLabel()
                                + " to "
                                + newField.getLabel()
                                + " (e.g., singular ↔ repeated).");
            }
        }
    }

    private static Map<String, DescriptorProto> indexByName(FileDescriptorProto fileProto) {
        Map<String, DescriptorProto> out = new HashMap<>(fileProto.getMessageTypeCount());
        for (DescriptorProto msg : fileProto.getMessageTypeList()) {
            out.put(msg.getName(), msg);
        }
        return out;
    }

    private static Map<Integer, FieldDescriptorProto> indexFieldsByNumber(DescriptorProto message) {
        Map<Integer, FieldDescriptorProto> out = new HashMap<>(message.getFieldCount());
        for (FieldDescriptorProto field : message.getFieldList()) {
            out.put(field.getNumber(), field);
        }
        return out;
    }

    private static FileDescriptorProto parseOrThrow(byte[] protoBytes, String which) {
        try {
            return FileDescriptorProto.parseFrom(protoBytes);
        } catch (InvalidProtocolBufferException e) {
            throw new SchemaEvolutionException(
                    "could not parse " + which + " schema as FileDescriptorProto", e);
        }
    }
}
