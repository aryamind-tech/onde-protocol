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
package io.onde.protocol.producer;

/**
 * Producer durability policy, per T5 §9.1 (Fsync Modes). Trades latency against the size of the
 * worst-case loss window on a JVM or OS crash.
 *
 * <p>"fsync" here means both {@code MappedByteBuffer.force()} on the active segment AND {@code
 * RocksDB.flushWal(true)} on the CAS store — without both, an acked event might survive while its
 * head pointer does not, or vice versa.
 */
public enum FsyncMode {

    /**
     * fsync after every successful write. Highest durability — every event that returned from
     * {@code writeEvent} is on disk before the call returns. Spec target: ~50 μs per write. Use for
     * financial / compliance workloads with zero loss requirement.
     */
    PER_WRITE,

    /**
     * fsync after every {@code batchSize} writes (count-based batch). The worst-case loss window is
     * the last unflushed batch. Spec default and production sweet spot.
     */
    PER_BATCH,

    /**
     * Never fsync from {@code writeEvent}; rely on the OS page-cache flusher and any explicit
     * {@code flush()} call from the application. Lowest latency, largest loss window. Development
     * and benchmarks only.
     */
    OS
}
