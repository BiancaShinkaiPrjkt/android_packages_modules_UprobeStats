/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Specific errors for UprobeStats.

/// Specific error variants for UprobeStats.
use crate::bpf_types::{BpfMap, BpfProgram};
use std::fmt;

/// Error type for UprobeStats operations, carrying context about the BPF program and map.
#[derive(Debug)]
pub struct UprobeStatsError {
    /// The BPF program associated with the error, if any.
    pub bpf_program: Option<BpfProgram>,
    /// The BPF map associated with the error, if any.
    pub bpf_map: Option<BpfMap>,
    /// The kind of error that occurred.
    pub kind: UprobeStatsErrorKind,
}

impl fmt::Display for UprobeStatsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UprobeStats error in program {:?} on map {:?}: {}",
            self.bpf_program, self.bpf_map, self.kind
        )
    }
}

impl std::error::Error for UprobeStatsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.kind)
    }
}

/// Specific kinds of errors that can occur in UprobeStats.
#[derive(thiserror::Error, Debug)]
pub enum UprobeStatsErrorKind {
    /// An error reported by the BPF program itself (e.g. failure point).
    #[error("BPF program error: {0}")]
    BpfProgramError(i64),

    /// Data read from the BPF ring buffer was invalid.
    #[error("BPF data invalid: {0}")]
    BpfDataInvalid(i64),

    /// Failed to poll the BPF ring buffer.
    #[error("BPF ring buffer poll failed")]
    BpfRingBufferPollFailed(#[source] anyhow::Error),

    /// Failed to attach the BPF program.
    #[error("BPF program attach failed")]
    BpfProgramAttachFailed(#[source] anyhow::Error),

    /// Failed to create BPF ring buffer.
    #[error("BPF ring buffer create failed")]
    BpfRingBufferCreateFailed(#[source] anyhow::Error),

    /// A generic error.
    #[error(transparent)]
    GenericError(#[from] anyhow::Error),
}
