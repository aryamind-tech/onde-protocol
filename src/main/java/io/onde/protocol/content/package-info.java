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

/**
 * By-reference payload mode for Onde events (PM.01, spec v2.4).
 *
 * <p>The default Onde payload mode is INLINE: each {@link io.onde.protocol.event.OndeEvent} carries
 * its application bytes inside its {@code payload} field, and the chain hash binds those bytes
 * directly. Inline is the right default for small structured events (trade records, claim events,
 * access logs at the metadata level).
 *
 * <p>Some workloads need a different mode. Large content events ("a 100MB file was transferred"),
 * customer-storage-of-record (the customer already has S3, a DB, a document store), and privacy
 * sovereignty (GDPR, data residency) all push the content out of Onde while still requiring
 * cryptographic proof of "what happened, when, by whom". For these cases an event records a {@link
 * ContentRef} — URI plus content hash plus size plus type — instead of the bytes.
 *
 * <p>Mode is recovered from the event's {@code schema_hash}: events declaring {@link
 * ContentRefSchema#SCHEMA_HASH} are by-reference, all others are inline. Because schema_hash is in
 * the canonical preimage and the preimage is signed, an attacker cannot flip an event between modes
 * without invalidating the producer's signature.
 *
 * <p>The chain hash binding is identical to inline events: {@link
 * io.onde.protocol.chain.HashComputer} hashes the same preimage layout, only the meaning of the
 * payload bytes differs (raw application bytes vs canonical {@code ContentRef} encoding).
 *
 * <p>Producers attach a ref via the SDK's {@code WriteRequestBuilder.contentRef(...)} convenience.
 * Verifiers detect by-reference events via {@link OndeContent#payloadMode}, decode them via {@link
 * OndeContent#contentRef}, and (for full content verification) resolve the URI through a {@code
 * ContentResolver} (defined in {@code onde-verify}). Witness preserves both modes unchanged —
 * content fetching is a verifier-side concern, not a witness-side concern.
 *
 * @see io.onde.protocol.content.PayloadMode
 * @see io.onde.protocol.content.ContentRef
 * @see io.onde.protocol.content.ContentRefSchema
 * @see io.onde.protocol.content.ContentRefCodec
 * @see io.onde.protocol.content.OndeContent
 */
package io.onde.protocol.content;
