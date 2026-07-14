use crate::{
    atom::{AtomWriter, CodegenAtom},
    bpf_handler::Handler,
    bpf_types::BpfMap,
    config_resolver::ResolvedTask,
    error::UprobeStatsErrorKind,
    string::java_string_bytes_as_string,
};
use anyhow::{Result, bail};
use log::debug;
use std::collections::HashMap;
use uprobestats_bpf_structs::KeepAliveEvent;

const BEHAVIOR_TYPE_HIGH_FREQUENCY_ACQUISITION: i32 = 1;
const BEHAVIOR_TYPE_MULTIPLE_SIMULTANEOUS_LOCKS: i32 = 2;
const BEHAVIOR_TYPE_LONG_HELD_LOCK: i32 = 3;
const BEHAVIOR_TYPE_CYCLING_WAKELOCKS: i32 = 4;

const VARIANT_ACQUIRE: u32 = 1;
const VARIANT_RELEASE: u32 = 2;

const FIRST_APPLICATION_UID: i32 = 10000;
const PER_USER_RANGE: i32 = 100000;

const PARTIAL_WAKE_LOCK: i32 = 1;
const WAKE_LOCK_LEVEL_MASK: i32 = 0xffff;

// Suspicious pattern thresholds

// High-Frequency Acquisition: Triggers if a package acquires a lock `HIGH_FREQ_THRESHOLD`
// times within `HIGH_FREQ_WINDOW_NS`. This indicates a potential bug where an app
// rapidly acquires and releases wakelocks, burning battery through CPU overhead.
const HIGH_FREQ_THRESHOLD: usize = 50;
const HIGH_FREQ_WINDOW_NS: u64 = 5_000_000_000; // 5 seconds

// Multiple Simultaneous Locks: Triggers if a single package holds `CONCURRENT_LOCKS_THRESHOLD`
// or more wakelocks at the exact same time. Apps typically only need a few wakelocks.
const CONCURRENT_LOCKS_THRESHOLD: usize = 10;

// Long-Held Lock: Triggers if a single wakelock is held continuously for longer than
// `LONG_HELD_THRESHOLD_NS`. This often indicates a stuck background process or a
// leaked wakelock.
const LONG_HELD_THRESHOLD_NS: u64 = 600_000_000_000; // 10 minutes

// Cycling Wakelocks: Triggers if a specific wakelock tag is released and reacquired
// within `CYCLING_GAP_NS`, and this pattern repeats `CYCLING_COUNT_THRESHOLD` times.
// This indicates an app repeatedly waking up the device for short tasks instead of
// batching them.
const CYCLING_GAP_NS: u64 = 35_000_000_000; // ~30 seconds gap
const CYCLING_MARGIN_NS: u64 = 5_000_000_000; // 5 seconds margin to account for hold time
const CYCLING_MIN_GAP_NS: u64 = 2_000_000_000; // 2 seconds minimum to avoid overlapping with high frequency
const CYCLING_COUNT_THRESHOLD: usize = 5;

#[derive(Clone, Debug)]
struct Event {
    uid: i32,
    variant: u32,
    timestamp_ns: u64,
    lock_address: u64,
    tag: String,
    package_name: String,
    flags: i32,
}

#[derive(Default)]
struct PackageState {
    recent_acquires: std::collections::VecDeque<u64>,
    active_lock_count: usize,
    last_release: u64,
    last_acquire: u64,
    cycling_count: usize,
    reported_high_freq: bool,
    reported_cycling: bool,
    reported_concurrent: bool,
}

/// Handler for KeepAlive events.
#[derive(Default)]
pub struct KeepAliveHandler<A> {
    writer: A,
    events: Vec<Event>,
    active_locks: HashMap<u64, Event>,
    package_states: HashMap<String, PackageState>,
    reported_long_held: std::collections::HashSet<u64>,
    global_max_timestamp: u64,
    current_batch_acquires: std::collections::HashSet<u64>,
}

impl<A: AtomWriter<CodegenAtom>> KeepAliveHandler<A> {
    fn handle_acquire(&mut self, event: &Event) -> Result<()> {
        let is_update = self.active_locks.contains_key(&event.lock_address);

        // Track globally since release events from BPF have uid=0
        self.active_locks.insert(event.lock_address, event.clone());

        if is_update {
            return Ok(());
        }

        let package_name = event.package_name.clone();

        let state = self.package_states.entry(package_name.clone()).or_default();

        // Detect High-Frequency Acquisition (50x in 5sec)
        state.recent_acquires.push_back(event.timestamp_ns);
        while let Some(&oldest) = state.recent_acquires.front() {
            let elapsed = event.timestamp_ns.checked_sub(oldest).ok_or_else(|| {
                anyhow::anyhow!(
                    "Time went backwards: event_ns={}, oldest_ns={}",
                    event.timestamp_ns,
                    oldest
                )
            })?;
            if elapsed > HIGH_FREQ_WINDOW_NS {
                state.recent_acquires.pop_front();
            } else {
                break;
            }
        }
        if state.recent_acquires.len() >= HIGH_FREQ_THRESHOLD {
            if !state.reported_high_freq {
                debug!(
                    "Suspicious: High-Frequency Acquisition: package={}, uid={}, {} locks in 5s",
                    package_name,
                    event.uid,
                    state.recent_acquires.len()
                );

                self.writer.write(CodegenAtom::SuspiciousWakelockBehaviorReported {
                    behavior_type: BEHAVIOR_TYPE_HIGH_FREQUENCY_ACQUISITION,
                    uid: event.uid,
                    flags: event.flags,
                    tag: event.tag.clone(),
                });

                state.reported_high_freq = true;
            }
        } else {
            // Reset if it drops back down, allowing it to trigger again later
            state.reported_high_freq = false;
        }

        // Detect Cycling Wakelocks (release/reacquire every ~30sec)
        if state.last_acquire > 0 {
            let gap = event.timestamp_ns.checked_sub(state.last_acquire).ok_or_else(|| {
                anyhow::anyhow!(
                    "Time went backwards: event_ns={}, last_acquire_ns={}",
                    event.timestamp_ns,
                    state.last_acquire
                )
            })?;

            // Using last_acquire for cycle gaps to be immune to missing release events
            // We use CYCLING_GAP_NS + some margin because the gap between acquires includes the hold time
            if gap <= CYCLING_GAP_NS + CYCLING_MARGIN_NS {
                // Ignore very rapid re-acquisitions which are likely high-frequency behavior
                if gap > CYCLING_MIN_GAP_NS {
                    // Only increment cycling count if we are NOT currently in a high-frequency burst
                    // to prevent double-alerting. A burst of high frequency could look like cycling
                    // if occasionally jitter causes a gap > CYCLING_MIN_GAP_NS
                    if !state.reported_high_freq {
                        state.cycling_count += 1;
                        if state.cycling_count >= CYCLING_COUNT_THRESHOLD && !state.reported_cycling
                        {
                            debug!(
                                "Suspicious: Cycling Wakelocks: package={}, tag={}, uid={}",
                                package_name, event.tag, event.uid
                            );

                            self.writer.write(CodegenAtom::SuspiciousWakelockBehaviorReported {
                                behavior_type: BEHAVIOR_TYPE_CYCLING_WAKELOCKS,
                                uid: event.uid,
                                flags: event.flags,
                                tag: event.tag.clone(),
                            });

                            state.reported_cycling = true;
                        }
                    }
                }
            } else {
                state.cycling_count = 1;
                state.reported_cycling = false;
            }
        } else {
            state.cycling_count = 1;
        }

        state.last_acquire = event.timestamp_ns;
        state.active_lock_count += 1;

        // Detect Multiple Simultaneous Locks (10 at once)
        if state.active_lock_count >= CONCURRENT_LOCKS_THRESHOLD && !state.reported_concurrent {
            debug!(
                "Suspicious: Multiple Simultaneous Locks: package={}, count={}, uid={}",
                package_name, state.active_lock_count, event.uid
            );

            self.writer.write(CodegenAtom::SuspiciousWakelockBehaviorReported {
                behavior_type: BEHAVIOR_TYPE_MULTIPLE_SIMULTANEOUS_LOCKS,
                uid: event.uid,
                flags: event.flags,
                tag: event.tag.clone(),
            });

            state.reported_concurrent = true;
        }

        Ok(())
    }

    fn handle_release(&mut self, event: &Event) -> Result<()> {
        // Since BPF sets uid=0 on release, we look it up globally
        if let Some(acq_event) = self.active_locks.remove(&event.lock_address) {
            let package_name = acq_event.package_name.clone();
            if let Some(state) = self.package_states.get_mut(&package_name) {
                state.active_lock_count =
                    state.active_lock_count.checked_sub(1).ok_or_else(|| {
                        anyhow::anyhow!(
                            "active_lock_count dropped below zero for package {}",
                            package_name
                        )
                    })?;
                if state.active_lock_count == 0 {
                    state.reported_concurrent = false;
                }
                state.last_release = event.timestamp_ns;
            }
        }
        Ok(())
    }
}

// SAFETY: `KeepAliveEvent` is a struct defined in the given `MAP.path()`, and is guaranteed to match the
// layout of the corresponding C struct.
unsafe impl<A: AtomWriter<CodegenAtom>> Handler for KeepAliveHandler<A> {
    const MAP: BpfMap = BpfMap::KeepAliveOutputBuf;
    type T = KeepAliveEvent;

    fn on_item(&mut self, _task: &ResolvedTask, data: &KeepAliveEvent) -> Result<()> {
        if data.error_code < 0 {
            return Err(UprobeStatsErrorKind::BpfProgramError(data.error_code.into()).into());
        }

        // Early filtering to avoid string allocations and processing overhead
        if data.variant == VARIANT_ACQUIRE {
            // Filter out system apps for Acquire events.
            if (data.uid % PER_USER_RANGE) < FIRST_APPLICATION_UID {
                return Ok(());
            }

            // Filter out non-partial wakelocks.
            if (data.flags & WAKE_LOCK_LEVEL_MASK) != PARTIAL_WAKE_LOCK {
                return Ok(());
            }

            self.current_batch_acquires.insert(data.lock_address);
        } else if data.variant == VARIANT_RELEASE {
            // For Release events, check if we are tracking this lock.
            // It must be either currently active OR acquired in this current batch.
            let is_tracked = self.active_locks.contains_key(&data.lock_address)
                || self.current_batch_acquires.contains(&data.lock_address);

            if !is_tracked {
                return Ok(());
            }
        } else {
            bail!("got a variant that should never happen: {}", data.variant);
        }

        let timestamp_ns = data.timestamp_ns;
        #[cfg(target_pointer_width = "32")]
        let timestamp_ns = timestamp_ns.into();

        let package_name = java_string_bytes_as_string(&data.package_name)?;
        let tag = java_string_bytes_as_string(&data.tag)?;

        if data.variant == VARIANT_ACQUIRE {
            let pkg_empty = package_name.is_empty();
            let tag_empty = tag.is_empty();
            if pkg_empty && tag_empty {
                return Err(UprobeStatsErrorKind::BpfDataInvalid(3).into());
            } else if pkg_empty {
                return Err(UprobeStatsErrorKind::BpfDataInvalid(1).into());
            } else if tag_empty {
                return Err(UprobeStatsErrorKind::BpfDataInvalid(2).into());
            }
        }

        debug!(
            "KeepAliveEvent: uid: {}, variant: {}, lock_address: {}, tag: {}, package_name: {}, flags: {}",
            data.uid, data.variant, data.lock_address, tag, package_name, data.flags
        );

        let event = Event {
            uid: data.uid,
            variant: data.variant,
            timestamp_ns,
            lock_address: data.lock_address,
            tag: tag.to_string(),
            package_name: package_name.to_string(),
            flags: data.flags,
        };

        self.events.push(event);

        Ok(())
    }

    fn on_finished(&mut self) -> Result<()> {
        // Sort events in this batch by timestamp in descending order so we can pop them from the back
        self.events.sort_by_key(|e| std::cmp::Reverse(e.timestamp_ns));

        // Process sorted events to maintain state and detect patterns
        let mut max_timestamp_seen = 0;

        while let Some(event) = self.events.pop() {
            max_timestamp_seen = max_timestamp_seen.max(event.timestamp_ns);

            match event.variant {
                VARIANT_ACQUIRE => self.handle_acquire(&event)?,
                VARIANT_RELEASE => self.handle_release(&event)?,
                _ => bail!("got a variant that should never happen: {}", event.variant),
            }
        }

        self.global_max_timestamp = self.global_max_timestamp.max(max_timestamp_seen);

        // Detect Long-Held Lock (no release after a threshold)
        // TODO(b/496183567): Handle disabled wakelocks to avoid false positives when an app is cached.
        if self.global_max_timestamp > 0 {
            for (lock_addr, acq_event) in self.active_locks.iter() {
                let elapsed = self
                    .global_max_timestamp
                    .checked_sub(acq_event.timestamp_ns)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "Time went backwards: global_max={}, acq_ns={}",
                            self.global_max_timestamp,
                            acq_event.timestamp_ns
                        )
                    })?;

                if elapsed > LONG_HELD_THRESHOLD_NS && self.reported_long_held.insert(*lock_addr) {
                    debug!(
                        "Suspicious: Long-Held Lock: package={}, tag={}, lock_addr={}, uid={}",
                        acq_event.package_name, acq_event.tag, lock_addr, acq_event.uid
                    );

                    self.writer.write(CodegenAtom::SuspiciousWakelockBehaviorReported {
                        behavior_type: BEHAVIOR_TYPE_LONG_HELD_LOCK,
                        uid: acq_event.uid,
                        flags: acq_event.flags,
                        tag: acq_event.tag.clone(),
                    });
                }
            }
        }

        self.current_batch_acquires.clear();

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        atom::{CodegenAtom, test::TestAtomWriter},
        config_resolver::{ResolvedProcess, ResolvedTask},
    };
    use libc::c_char;
    use std::{collections::HashSet, time::Duration};

    fn create_dummy_task() -> ResolvedTask {
        ResolvedTask {
            id: 1,
            duration: Duration::from_secs(0),
            resolved_process: ResolvedProcess { pid: 0, uid: 0, name: "".to_string() },
            resolved_probes: vec![],
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
            generic_delivery_config: None,
        }
    }

    fn create_java_string_bytes(s: &str) -> uprobestats_bpf_structs::JavaStringBytes {
        let bytes = s.as_bytes();
        let mut data = [0; 128];
        for (i, &b) in bytes.iter().enumerate() {
            if i < 128 {
                data[i] = b as c_char;
            }
        }
        uprobestats_bpf_structs::JavaStringBytes {
            encoding: 0,
            length_bytes: bytes.len() as u32,
            original_char_count: bytes.len() as u32,
            data,
        }
    }

    fn create_keep_alive_event(
        variant: u32,
        uid: i32,
        flags: i32,
        timestamp_ns: u64,
        lock_address: u64,
        tag: &str,
        package_name: &str,
    ) -> KeepAliveEvent {
        KeepAliveEvent {
            error_code: 0,
            variant,
            uid,
            flags,
            timestamp_ns,
            lock_address,
            tag: create_java_string_bytes(tag),
            package_name: create_java_string_bytes(package_name),
        }
    }

    #[test]
    fn test_high_frequency_acquisition() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 1;

        // Trigger High-Frequency Acquisition
        for i in 0..HIGH_FREQ_THRESHOLD {
            // Release immediately to keep active_lock_count low.
            let tag = format!("WakelockTag_{}", i);
            let lock_addr = 1000 + i as u64;
            let time_ns = (i as u64) * 10_000_000; // 10ms apart

            let acquire_event = create_keep_alive_event(
                VARIANT_ACQUIRE,
                uid,
                flags,
                time_ns,
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &acquire_event)?;

            let release_event = create_keep_alive_event(
                VARIANT_RELEASE,
                0,
                flags,
                time_ns + 1_000_000, // 1ms later
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &release_event)?;
        }
        handler.on_finished()?;

        // It should not trigger Cycling Wakelocks because the gap between re-acquisitions
        // (10ms) is smaller than the minimum required for cycling (CYCLING_MIN_GAP_NS).
        assert_eq!(
            handler.writer.written,
            vec![CodegenAtom::SuspiciousWakelockBehaviorReported {
                behavior_type: BEHAVIOR_TYPE_HIGH_FREQUENCY_ACQUISITION,
                uid,
                flags,
                tag: format!("WakelockTag_{}", HIGH_FREQ_THRESHOLD - 1),
            }]
        );

        Ok(())
    }

    #[test]
    fn test_multiple_simultaneous_locks() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let tag = "WakelockTag";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 1;

        // Trigger Multiple Simultaneous Locks
        for i in 0..CONCURRENT_LOCKS_THRESHOLD {
            let event = create_keep_alive_event(
                VARIANT_ACQUIRE,
                uid,
                flags,
                (i as u64) * 10_000_000,
                2000 + i as u64, // Different lock addresses
                tag,
                package_name,
            );
            handler.on_item(&task, &event)?;
        }
        handler.on_finished()?;

        assert_eq!(
            handler.writer.written,
            vec![CodegenAtom::SuspiciousWakelockBehaviorReported {
                behavior_type: BEHAVIOR_TYPE_MULTIPLE_SIMULTANEOUS_LOCKS,
                uid,
                flags,
                tag: tag.to_string(),
            }]
        );

        Ok(())
    }

    #[test]
    fn test_long_held_lock() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let tag = "WakelockTag";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 1;
        let lock_addr = 3000;

        let acquire_event = create_keep_alive_event(
            VARIANT_ACQUIRE,
            uid,
            flags,
            1000,
            lock_addr,
            tag,
            package_name,
        );
        handler.on_item(&task, &acquire_event)?;

        // Another event much later to advance global max timestamp
        let other_event = create_keep_alive_event(
            VARIANT_ACQUIRE,
            uid,
            flags,
            1000 + LONG_HELD_THRESHOLD_NS + 1,
            lock_addr + 1,
            tag,
            package_name,
        );
        handler.on_item(&task, &other_event)?;

        handler.on_finished()?;

        assert_eq!(
            handler.writer.written,
            vec![CodegenAtom::SuspiciousWakelockBehaviorReported {
                behavior_type: BEHAVIOR_TYPE_LONG_HELD_LOCK,
                uid,
                flags,
                tag: tag.to_string(),
            }]
        );

        Ok(())
    }

    #[test]
    fn test_cycling_wakelocks() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 1;
        let mut lock_addr = 4000;

        let mut current_time = 1000;
        let mut last_tag = String::new();

        for i in 0..CYCLING_COUNT_THRESHOLD {
            let tag = format!("WakelockTag_{}", i);
            last_tag = tag.clone();

            let acquire_event = create_keep_alive_event(
                VARIANT_ACQUIRE,
                uid,
                flags,
                current_time,
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &acquire_event)?;

            current_time += 1_000_000; // 1 ms later

            let release_event = create_keep_alive_event(
                VARIANT_RELEASE,
                0,
                flags,
                current_time,
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &release_event)?;

            current_time += CYCLING_GAP_NS - 1_000_000; // Small gap to trigger cycling
            lock_addr += 1;
        }
        handler.on_finished()?;

        assert_eq!(
            handler.writer.written,
            vec![CodegenAtom::SuspiciousWakelockBehaviorReported {
                behavior_type: BEHAVIOR_TYPE_CYCLING_WAKELOCKS,
                uid,
                flags,
                tag: last_tag,
            }]
        );

        Ok(())
    }

    #[test]
    fn test_cycling_wakelocks_ignored_for_rapid_reacquisition() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 1;
        let mut lock_addr = 4000;

        let mut current_time = 1000;

        // Run more than CYCLING_COUNT_THRESHOLD iterations
        for i in 0..10 {
            let tag = format!("WakelockTag_{}", i);

            let acquire_event = create_keep_alive_event(
                VARIANT_ACQUIRE,
                uid,
                flags,
                current_time,
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &acquire_event)?;

            let release_event = create_keep_alive_event(
                VARIANT_RELEASE,
                0,
                flags,
                current_time + 10_000_000, // hold for 10ms
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &release_event)?;

            // Gap is 1 second, which is <= CYCLING_MIN_GAP_NS (2 seconds)
            // So it should be considered rapid re-acquisition and ignored for cycling.
            current_time += 1_000_000_000;
            lock_addr += 1;
        }
        handler.on_finished()?;

        // Should not trigger any alerts, neither high frequency (only 10) nor cycling (rapid re-acquisition ignored).
        assert_eq!(handler.writer.written.len(), 0);

        Ok(())
    }

    #[test]
    fn test_cycling_wakelocks_broken_cycle() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 1;
        let mut lock_addr = 4000;

        let mut current_time = 1000;

        // Perform 4 acquires with proper cycling gap
        for _ in 0..4 {
            let tag = "WakelockTag";

            let acquire_event = create_keep_alive_event(
                VARIANT_ACQUIRE,
                uid,
                flags,
                current_time,
                lock_addr,
                tag,
                package_name,
            );
            handler.on_item(&task, &acquire_event)?;

            let release_event = create_keep_alive_event(
                VARIANT_RELEASE,
                0,
                flags,
                current_time + 100_000_000,
                lock_addr,
                tag,
                package_name,
            );
            handler.on_item(&task, &release_event)?;

            current_time += 5_000_000_000; // 5s gap (valid for cycling)
            lock_addr += 1;
        }

        // Now perform a long gap > CYCLING_GAP_NS + CYCLING_MARGIN_NS (35s + 5s = 40s)
        current_time += 45_000_000_000;

        // Perform 4 more acquires with proper cycling gap
        for _ in 0..4 {
            let tag = "WakelockTag";

            let acquire_event = create_keep_alive_event(
                VARIANT_ACQUIRE,
                uid,
                flags,
                current_time,
                lock_addr,
                tag,
                package_name,
            );
            handler.on_item(&task, &acquire_event)?;

            let release_event = create_keep_alive_event(
                VARIANT_RELEASE,
                0,
                flags,
                current_time + 100_000_000,
                lock_addr,
                tag,
                package_name,
            );
            handler.on_item(&task, &release_event)?;

            current_time += 5_000_000_000; // 5s gap
            lock_addr += 1;
        }

        handler.on_finished()?;

        // Should not trigger cycling because neither sequence reached CYCLING_COUNT_THRESHOLD (5)
        // and the long gap broke the cycle.
        assert_eq!(handler.writer.written.len(), 0);

        Ok(())
    }

    #[test]
    fn test_cycling_wakelocks_ignored_during_high_freq() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 1;
        let mut lock_addr = 5000;
        let mut current_time = 1000;

        // Trigger High-Frequency Acquisition (50 acquires in 0.5 seconds)
        for i in 0..HIGH_FREQ_THRESHOLD {
            let tag = format!("WakelockTag_HF_{}", i);
            let acquire_event = create_keep_alive_event(
                VARIANT_ACQUIRE,
                uid,
                flags,
                current_time,
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &acquire_event)?;

            let release_event = create_keep_alive_event(
                VARIANT_RELEASE,
                0,
                flags,
                current_time + 1_000_000,
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &release_event)?;

            current_time += 10_000_000; // 10ms gap
            lock_addr += 1;
        }

        // Advance time to start evaluating cycling (e.g. 3 seconds later).
        // Since 3 seconds <= HIGH_FREQ_WINDOW_NS (5s), the queue still has all 50 items.
        // Thus, reported_high_freq will remain true.
        current_time += 3_000_000_000;

        // We will now simulate 4 "cycle" iterations.
        // The first iteration will occur while reported_high_freq is true, so cycling_count
        // should NOT increment. Without high frequency protection, 4 iterations would reach
        // the threshold of 5 and trigger the cycling alert.
        for i in 0..(CYCLING_COUNT_THRESHOLD - 1) {
            let tag = format!("WakelockTag_Cycle_{}", i);

            let acquire_event = create_keep_alive_event(
                VARIANT_ACQUIRE,
                uid,
                flags,
                current_time,
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &acquire_event)?;

            let release_event = create_keep_alive_event(
                VARIANT_RELEASE,
                0,
                flags,
                current_time + 100_000_000,
                lock_addr,
                &tag,
                package_name,
            );
            handler.on_item(&task, &release_event)?;

            // 3s gap
            current_time += 3_000_000_000;
            lock_addr += 1;
        }

        handler.on_finished()?;

        // High frequency reported once. Cycling wakelocks should NOT be reported because
        // the first event of the cycle fell inside the high frequency window, so the cycle
        // only counted up to CYCLING_COUNT_THRESHOLD - 1 valid increments.
        assert_eq!(handler.writer.written.len(), 1);

        if let CodegenAtom::SuspiciousWakelockBehaviorReported { behavior_type, .. } =
            &handler.writer.written[0]
        {
            assert_eq!(*behavior_type, BEHAVIOR_TYPE_HIGH_FREQUENCY_ACQUISITION);
        } else {
            panic!("Expected High Frequency Behavior");
        }

        Ok(())
    }

    #[test]
    fn test_benign_short_lived_wakelock() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let tag = "WakelockTag";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 1; // PARTIAL_WAKE_LOCK
        let lock_addr = 5000;

        let acquire_event = create_keep_alive_event(
            VARIANT_ACQUIRE,
            uid,
            flags,
            1000,
            lock_addr,
            tag,
            package_name,
        );
        handler.on_item(&task, &acquire_event)?;

        let release_event = create_keep_alive_event(
            VARIANT_RELEASE,
            0,
            flags,
            1000 + 5_000_000_000, // Released after 5 seconds
            lock_addr,
            tag,
            package_name,
        );
        handler.on_item(&task, &release_event)?;

        handler.on_finished()?;

        // Should not trigger any alerts
        assert_eq!(handler.writer.written.len(), 0);

        Ok(())
    }

    #[test]
    fn test_benign_screen_wakelock() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let tag = "ScreenWakelockTag";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 6; // SCREEN_DIM_WAKE_LOCK
        let lock_addr = 6000;

        let acquire_event = create_keep_alive_event(
            VARIANT_ACQUIRE,
            uid,
            flags,
            1000,
            lock_addr,
            tag,
            package_name,
        );
        handler.on_item(&task, &acquire_event)?;

        let release_event = create_keep_alive_event(
            VARIANT_RELEASE,
            0,
            flags,
            1000 + 30_000_000_000, // Released after 30 seconds
            lock_addr,
            tag,
            package_name,
        );
        handler.on_item(&task, &release_event)?;

        handler.on_finished()?;

        // Should not trigger any alerts
        assert_eq!(handler.writer.written.len(), 0);

        Ok(())
    }

    #[test]
    fn keepalive_event_with_error_bails() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let data = KeepAliveEvent {
            error_code: -1,
            ..create_keep_alive_event(
                VARIANT_ACQUIRE,
                FIRST_APPLICATION_UID + 1,
                1,
                1000,
                1234,
                "tag",
                "pkg",
            )
        };

        let result = handler.on_item(&task, &data);
        assert!(matches!(
            result.as_ref().err().and_then(|e| e.downcast_ref::<UprobeStatsErrorKind>()),
            Some(UprobeStatsErrorKind::BpfProgramError(-1))
        ));
        assert!(handler.writer.written.is_empty());
        Ok(())
    }

    #[test]
    fn keepalive_event_empty_fields_fail() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        // empty package_name
        let data = create_keep_alive_event(
            VARIANT_ACQUIRE,
            FIRST_APPLICATION_UID + 1,
            1,
            1000,
            1234,
            "tag",
            "",
        );
        let result = handler.on_item(&task, &data);
        assert!(matches!(
            result.as_ref().err().and_then(|e| e.downcast_ref::<UprobeStatsErrorKind>()),
            Some(UprobeStatsErrorKind::BpfDataInvalid(1))
        ));

        // empty tag
        let data = create_keep_alive_event(
            VARIANT_ACQUIRE,
            FIRST_APPLICATION_UID + 1,
            1,
            1000,
            1234,
            "",
            "pkg",
        );
        let result = handler.on_item(&task, &data);
        assert!(matches!(
            result.as_ref().err().and_then(|e| e.downcast_ref::<UprobeStatsErrorKind>()),
            Some(UprobeStatsErrorKind::BpfDataInvalid(2))
        ));

        // empty tag and package_name
        let data = create_keep_alive_event(
            VARIANT_ACQUIRE,
            FIRST_APPLICATION_UID + 1,
            1,
            1000,
            1234,
            "",
            "",
        );
        let result = handler.on_item(&task, &data);
        assert!(matches!(
            result.as_ref().err().and_then(|e| e.downcast_ref::<UprobeStatsErrorKind>()),
            Some(UprobeStatsErrorKind::BpfDataInvalid(3))
        ));

        Ok(())
    }

    #[test]
    fn keepalive_event_empty_fields_variant_release_succeed() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        // We need an active lock to be tracked so that we don't bail out early
        // on variant release for an untracked lock.
        let acquire_data = create_keep_alive_event(
            VARIANT_ACQUIRE,
            FIRST_APPLICATION_UID + 1,
            1,
            1000,
            1234,
            "tag",
            "pkg",
        );
        handler.on_item(&task, &acquire_data)?;

        // empty tag and package_name for release
        let release_data = create_keep_alive_event(VARIANT_RELEASE, 0, 1, 2000, 1234, "", "");
        assert!(handler.on_item(&task, &release_data).is_ok());

        Ok(())
    }

    #[test]
    fn test_non_partial_wakelock_ignored() -> Result<()> {
        let writer = TestAtomWriter::<CodegenAtom>::default();
        let mut handler = KeepAliveHandler { writer, ..Default::default() };
        let task = create_dummy_task();

        let package_name = "com.test.app";
        let tag = "WakelockTag";
        let uid = FIRST_APPLICATION_UID + 1;
        let flags = 6; // SCREEN_DIM_WAKE_LOCK (Non-partial)
        let lock_addr = 3000;

        let acquire_event = create_keep_alive_event(
            VARIANT_ACQUIRE,
            uid,
            flags,
            1000,
            lock_addr,
            tag,
            package_name,
        );
        handler.on_item(&task, &acquire_event)?;

        // Advance time past the threshold
        let other_event = create_keep_alive_event(
            VARIANT_ACQUIRE,
            uid,
            flags,
            1000 + LONG_HELD_THRESHOLD_NS + 1,
            lock_addr + 1,
            tag,
            package_name,
        );
        handler.on_item(&task, &other_event)?;

        handler.on_finished()?;

        // Should NOT trigger any alerts because it is not a PARTIAL_WAKE_LOCK
        assert_eq!(handler.writer.written.len(), 0);

        Ok(())
    }
}
