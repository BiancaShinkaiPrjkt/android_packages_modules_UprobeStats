//! Task management core functionality
use anyhow::Result;

/// Provide the OS-dependent details necessary for managing UprobeStats tasks.
pub trait TaskInterface {
    /// The type of file descriptor returned by `attach_uprobe`.
    type Fd;

    /// Attaches a uprobe to the given method in the specified process.
    fn attach_uprobe(
        &self,
        container_path: String,
        method_offset: u32,
        pid: i32,
        bpf_prog_path: String,
    ) -> Result<Self::Fd>;

    /// Discards stale values from the specified BPF ring buffer.
    fn discard_ring_buffer(&self, map_path: &str) -> Result<bool>;
}
