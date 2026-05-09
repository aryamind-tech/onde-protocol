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
package io.onde.protocol.lifecycle;

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import io.onde.protocol.event.EventHash;
import io.onde.protocol.lifecycle.proto.ConsumerError;
import io.onde.protocol.lifecycle.proto.ProducerRegistered;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Codecs for the two annotation-runtime lifecycle event types added in 09.11 (D47): {@link
 * ProducerRegistered} (D47) and {@link ConsumerError} (D47.2). Mirrors the existing codec patterns
 * (IndexEntryCodec, NodeTrustCodec) — deterministic protobuf-3 serialization, schema-hash-only type
 * discriminator, bounds checking on hash fields.
 */
public final class RuntimeLifecycleCodec {

    private RuntimeLifecycleCodec() {}

    // ---------- ProducerRegistered ----------

    public static byte[] encodeRegistered(
            String producerId,
            byte[] producerKeyFingerprint,
            long registeredHlc,
            Map<String, String> metadata) {
        return buildRegistered(producerId, producerKeyFingerprint, registeredHlc, metadata)
                .toByteArray();
    }

    public static ProducerRegistered buildRegistered(
            String producerId,
            byte[] producerKeyFingerprint,
            long registeredHlc,
            Map<String, String> metadata) {
        Objects.requireNonNull(producerId, "producerId");
        if (producerId.isEmpty()) {
            throw new IllegalArgumentException("producerId must not be empty");
        }
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        if (producerKeyFingerprint.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "producerKeyFingerprint must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + producerKeyFingerprint.length);
        }
        Objects.requireNonNull(metadata, "metadata");
        return ProducerRegistered.newBuilder()
                .setProducerId(producerId)
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setRegisteredHlc(registeredHlc)
                .putAllMetadata(metadata)
                .build();
    }

    public static Optional<ProducerRegistered> tryDecodeRegistered(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        try {
            return Optional.of(ProducerRegistered.parseFrom(payload));
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }

    // ---------- ConsumerError ----------

    public static byte[] encodeError(
            String consumerId,
            byte[] failingEventHash,
            String exceptionClass,
            String exceptionMessage,
            long failedAtHlc) {
        return buildError(
                        consumerId, failingEventHash, exceptionClass, exceptionMessage, failedAtHlc)
                .toByteArray();
    }

    public static ConsumerError buildError(
            String consumerId,
            byte[] failingEventHash,
            String exceptionClass,
            String exceptionMessage,
            long failedAtHlc) {
        Objects.requireNonNull(consumerId, "consumerId");
        if (consumerId.isEmpty()) {
            throw new IllegalArgumentException("consumerId must not be empty");
        }
        Objects.requireNonNull(failingEventHash, "failingEventHash");
        if (failingEventHash.length != EventHash.LENGTH) {
            throw new IllegalArgumentException(
                    "failingEventHash must be "
                            + EventHash.LENGTH
                            + " bytes, got "
                            + failingEventHash.length);
        }
        Objects.requireNonNull(exceptionClass, "exceptionClass");
        if (exceptionClass.isEmpty()) {
            throw new IllegalArgumentException("exceptionClass must not be empty");
        }
        Objects.requireNonNull(exceptionMessage, "exceptionMessage");
        return ConsumerError.newBuilder()
                .setConsumerId(consumerId)
                .setFailingEventHash(ByteString.copyFrom(failingEventHash))
                .setExceptionClass(exceptionClass)
                .setExceptionMessage(exceptionMessage)
                .setFailedAtHlc(failedAtHlc)
                .build();
    }

    public static Optional<ConsumerError> tryDecodeError(byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        try {
            return Optional.of(ConsumerError.parseFrom(payload));
        } catch (InvalidProtocolBufferException e) {
            return Optional.empty();
        }
    }
}
