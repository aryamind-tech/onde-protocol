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
package io.onde.protocol.chain;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.fail;

import io.onde.protocol.event.EventHash;
import io.onde.protocol.event.MultiPartyMode;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Conformance harness: assert that {@link HashComputer#preimageMultiParty} and {@link
 * HashComputer#computeHashMultiParty} produce byte-identical output to the Python reference for
 * every vector in {@code onde-verify-python/tests/fixtures/multi-party-vectors.json}. This is the
 * Java-Python conformance check for the D49 multi-party preimage extension (09.13 Phase 8).
 *
 * <p>The fixture file is consumed via a sibling-checkout path lookup; if the fixture file is not
 * present the test is skipped (e.g. when onde-protocol is built standalone without the python
 * sibling repo on disk). CI environments that run the cross-impl harness MUST have both repos
 * checked out side-by-side.
 */
class MultiPartyVectorsConformanceTest {

    private static final Path FIXTURE =
            Path.of(System.getProperty("user.dir"))
                    .getParent()
                    .resolve("onde-verify-python/tests/fixtures/multi-party-vectors.json");

    @Test
    void allVectorsConform() throws IOException {
        if (!Files.exists(FIXTURE)) {
            // Sibling checkout missing — skip rather than fail; the conformance harness is
            // a cross-repo integration test, not a pure-protocol test.
            System.out.println("[skip] multi-party-vectors.json not found at " + FIXTURE);
            return;
        }
        String json = Files.readString(FIXTURE, StandardCharsets.UTF_8);
        // Tiny hand-rolled JSON parsing — we only need to extract a flat list of vector
        // objects and read their fields. Avoids pulling Jackson into onde-protocol.
        List<Vector> vectors = parseVectors(json);
        assertEquals(3, vectors.size(), "expected 3 multi-party vectors (C, D, E)");
        for (Vector v : vectors) {
            byte[] javaPreimage =
                    HashComputer.preimageMultiParty(
                            new EventHash(hexDecode(v.parentHash)),
                            v.hlc,
                            hexDecode(v.schemaHash),
                            hexDecode(v.producerKeyFingerprint),
                            MultiPartyMode.fromIndicator((byte) v.multiPartyIndicator),
                            v.additionalSigners,
                            v.thresholdRequired,
                            hexDecode(v.payload),
                            v.intendedAfter);
            assertArrayEquals(
                    hexDecode(v.expectedPreimageHex),
                    javaPreimage,
                    "preimage bytes differ for vector " + v.id);
            EventHash javaHash =
                    HashComputer.computeHashMultiParty(
                            new EventHash(hexDecode(v.parentHash)),
                            v.hlc,
                            hexDecode(v.schemaHash),
                            hexDecode(v.producerKeyFingerprint),
                            MultiPartyMode.fromIndicator((byte) v.multiPartyIndicator),
                            v.additionalSigners,
                            v.thresholdRequired,
                            hexDecode(v.payload),
                            v.intendedAfter);
            assertEquals(v.expectedHash, javaHash.toHex(), "hash differs for vector " + v.id);
        }
    }

    private static byte[] hexDecode(String s) {
        return HexFormat.of().parseHex(s);
    }

    /** Minimal vector record for the fixture entries we care about. */
    private static final class Vector {
        String id;
        String parentHash;
        long hlc;
        String schemaHash;
        String producerKeyFingerprint;
        int multiPartyIndicator;
        List<byte[]> additionalSigners = new ArrayList<>();
        int thresholdRequired;
        List<EventHash> intendedAfter = new ArrayList<>();
        String payload;
        String expectedPreimageHex;
        String expectedHash;
    }

    /**
     * Parse the multi-party-vectors.json payload into a list of {@link Vector}. This is a tiny
     * hand-rolled parser specialised to the known schema; pulling Jackson into onde-protocol just
     * for one cross-impl test would be overkill and would also drag in a non-trivial transitive
     * dependency footprint.
     */
    private static List<Vector> parseVectors(String json) {
        List<Vector> out = new ArrayList<>();
        int idx = json.indexOf("\"vectors\"");
        if (idx < 0) fail("no 'vectors' array in fixture");
        int arrStart = json.indexOf('[', idx);
        int depth = 0;
        int objStart = -1;
        for (int i = arrStart; i < json.length(); i++) {
            char c = json.charAt(i);
            if (c == '{') {
                if (depth == 0) objStart = i;
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    String objJson = json.substring(objStart, i + 1);
                    out.add(parseVector(objJson));
                }
            } else if (c == ']' && depth == 0) {
                break;
            }
        }
        return out;
    }

    private static Vector parseVector(String objJson) {
        Vector v = new Vector();
        v.id = scalar(objJson, "id");
        v.parentHash = scalar(objJson, "parent_hash");
        v.hlc = Long.parseLong(scalarRaw(objJson, "hlc"));
        v.schemaHash = scalar(objJson, "schema_hash");
        v.producerKeyFingerprint = scalar(objJson, "producer_key_fingerprint");
        v.multiPartyIndicator = Integer.parseInt(scalarRaw(objJson, "multi_party_indicator"));
        v.thresholdRequired = Integer.parseInt(scalarRaw(objJson, "threshold_required"));
        v.payload = scalar(objJson, "payload");
        v.expectedPreimageHex = scalar(objJson, "preimage_hex");
        v.expectedHash = scalar(objJson, "expected_hash");
        // additional_signers: array of hex strings
        for (String hex : stringArray(objJson, "additional_signers")) {
            v.additionalSigners.add(hexDecode(hex));
        }
        // intended_after: array of hex strings (may be empty)
        for (String hex : stringArray(objJson, "intended_after")) {
            v.intendedAfter.add(new EventHash(hexDecode(hex)));
        }
        assertNotNull(v.id, "vector id");
        return v;
    }

    private static String scalar(String json, String key) {
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) return null;
        int colon = json.indexOf(':', i);
        int firstQuote = json.indexOf('"', colon);
        int secondQuote = json.indexOf('"', firstQuote + 1);
        return json.substring(firstQuote + 1, secondQuote);
    }

    private static String scalarRaw(String json, String key) {
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) return "0";
        int colon = json.indexOf(':', i);
        // Skip whitespace
        int j = colon + 1;
        while (j < json.length() && Character.isWhitespace(json.charAt(j))) j++;
        int end = j;
        while (end < json.length()
                && (Character.isDigit(json.charAt(end)) || json.charAt(end) == '-')) end++;
        return json.substring(j, end);
    }

    private static List<String> stringArray(String json, String key) {
        List<String> out = new ArrayList<>();
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) return out;
        int arrStart = json.indexOf('[', i);
        int arrEnd = json.indexOf(']', arrStart);
        String inner = json.substring(arrStart + 1, arrEnd);
        int q = 0;
        while (q < inner.length()) {
            int qStart = inner.indexOf('"', q);
            if (qStart < 0) break;
            int qEnd = inner.indexOf('"', qStart + 1);
            if (qEnd < 0) break;
            out.add(inner.substring(qStart + 1, qEnd));
            q = qEnd + 1;
        }
        return out;
    }

    @SuppressWarnings("unused")
    private static String readResource(String path) throws IOException {
        try (InputStream in = MultiPartyVectorsConformanceTest.class.getResourceAsStream(path)) {
            if (in == null) return null;
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
