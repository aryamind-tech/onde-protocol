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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.google.protobuf.DescriptorProtos.DescriptorProto;
import com.google.protobuf.DescriptorProtos.FieldDescriptorProto;
import com.google.protobuf.DescriptorProtos.FieldDescriptorProto.Label;
import com.google.protobuf.DescriptorProtos.FieldDescriptorProto.Type;
import com.google.protobuf.DescriptorProtos.FileDescriptorProto;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Unit tests for the publish-time schema-evolution rules. */
class SchemaEvolutionValidatorTest {

    @Test
    @DisplayName("first version: no predecessor, only structural validity is checked")
    void firstVersionAccepted() {
        byte[] v1 = paymentV1().toByteArray();
        assertThatCode(() -> SchemaEvolutionValidator.validate(new byte[0], v1))
                .doesNotThrowAnyException();
        assertThatCode(() -> SchemaEvolutionValidator.validate(null, v1))
                .doesNotThrowAnyException();
    }

    @Test
    @DisplayName("adding a new optional field is backward-compatible")
    void addingFieldAllowed() {
        byte[] v1 = paymentV1().toByteArray();
        byte[] v2 = paymentV2_AddCurrency().toByteArray();
        assertThatCode(() -> SchemaEvolutionValidator.validate(v1, v2)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("removing a field is rejected — old events would silently lose data on decode")
    void removingFieldRejected() {
        byte[] v1 = paymentV1().toByteArray();
        byte[] vBad = paymentV1_RemoveAmount().toByteArray();
        assertThatThrownBy(() -> SchemaEvolutionValidator.validate(v1, vBad))
                .isInstanceOf(SchemaEvolutionException.class)
                .hasMessageContainingAll("breaking change", "removed", "amount_cents");
    }

    @Test
    @DisplayName("changing a field's wire type is rejected")
    void typeChangeRejected() {
        byte[] v1 = paymentV1().toByteArray();
        byte[] vBad = paymentV1_AmountAsString().toByteArray();
        assertThatThrownBy(() -> SchemaEvolutionValidator.validate(v1, vBad))
                .isInstanceOf(SchemaEvolutionException.class)
                .hasMessageContainingAll("breaking change", "type", "amount_cents");
    }

    @Test
    @DisplayName("renaming a field on the same number is rejected")
    void renameOnSameNumberRejected() {
        byte[] v1 = paymentV1().toByteArray();
        byte[] vBad = paymentV1_RenameAmount().toByteArray();
        assertThatThrownBy(() -> SchemaEvolutionValidator.validate(v1, vBad))
                .isInstanceOf(SchemaEvolutionException.class)
                .hasMessageContainingAll("renamed", "amount_cents");
    }

    @Test
    @DisplayName("removing a message type is rejected")
    void messageRemovalRejected() {
        byte[] v1 = paymentV1().toByteArray();
        byte[] vBad =
                FileDescriptorProto.newBuilder().setName("payment.proto").build().toByteArray();
        assertThatThrownBy(() -> SchemaEvolutionValidator.validate(v1, vBad))
                .isInstanceOf(SchemaEvolutionException.class)
                .hasMessageContainingAll("breaking change", "removed", "PaymentProcessed");
    }

    @Test
    @DisplayName("malformed proto bytes surface as SchemaEvolutionException, not RuntimeException")
    void malformedBytesRejectedCleanly() {
        byte[] garbage = new byte[] {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
        // Garbage in the new slot — fails parse before reaching the comparator.
        assertThat(
                assertThatThrownBy(() -> SchemaEvolutionValidator.validate(new byte[0], garbage))
                        .isInstanceOf(SchemaEvolutionException.class));
    }

    // -------------------------------------------------------------------------
    // Fixtures — deliberately minimal proto3 FileDescriptorProto graphs.
    // -------------------------------------------------------------------------

    private static FileDescriptorProto paymentV1() {
        return FileDescriptorProto.newBuilder()
                .setName("payment.proto")
                .setSyntax("proto3")
                .setPackage("test.payment")
                .addMessageType(
                        DescriptorProto.newBuilder()
                                .setName("PaymentProcessed")
                                .addField(field("payment_id", 1, Type.TYPE_STRING))
                                .addField(field("amount_cents", 2, Type.TYPE_INT64)))
                .build();
    }

    private static FileDescriptorProto paymentV2_AddCurrency() {
        return FileDescriptorProto.newBuilder()
                .setName("payment.proto")
                .setSyntax("proto3")
                .setPackage("test.payment")
                .addMessageType(
                        DescriptorProto.newBuilder()
                                .setName("PaymentProcessed")
                                .addField(field("payment_id", 1, Type.TYPE_STRING))
                                .addField(field("amount_cents", 2, Type.TYPE_INT64))
                                .addField(field("currency", 3, Type.TYPE_STRING)))
                .build();
    }

    private static FileDescriptorProto paymentV1_RemoveAmount() {
        return FileDescriptorProto.newBuilder()
                .setName("payment.proto")
                .setSyntax("proto3")
                .setPackage("test.payment")
                .addMessageType(
                        DescriptorProto.newBuilder()
                                .setName("PaymentProcessed")
                                .addField(field("payment_id", 1, Type.TYPE_STRING)))
                .build();
    }

    private static FileDescriptorProto paymentV1_AmountAsString() {
        return FileDescriptorProto.newBuilder()
                .setName("payment.proto")
                .setSyntax("proto3")
                .setPackage("test.payment")
                .addMessageType(
                        DescriptorProto.newBuilder()
                                .setName("PaymentProcessed")
                                .addField(field("payment_id", 1, Type.TYPE_STRING))
                                .addField(field("amount_cents", 2, Type.TYPE_STRING)))
                .build();
    }

    private static FileDescriptorProto paymentV1_RenameAmount() {
        return FileDescriptorProto.newBuilder()
                .setName("payment.proto")
                .setSyntax("proto3")
                .setPackage("test.payment")
                .addMessageType(
                        DescriptorProto.newBuilder()
                                .setName("PaymentProcessed")
                                .addField(field("payment_id", 1, Type.TYPE_STRING))
                                .addField(field("amount_minor_units", 2, Type.TYPE_INT64)))
                .build();
    }

    private static FieldDescriptorProto field(String name, int number, Type type) {
        return FieldDescriptorProto.newBuilder()
                .setName(name)
                .setNumber(number)
                .setType(type)
                .setLabel(Label.LABEL_OPTIONAL)
                .build();
    }
}
