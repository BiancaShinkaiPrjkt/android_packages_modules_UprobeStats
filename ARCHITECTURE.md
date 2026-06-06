# UprobeStats Architecture

This document provides a deeper look into the capabilities, limitations, and
system design of the UprobeStats module.

## Capabilities & Limitations

UprobeStats attaches kernel uprobes to executable functions in userspace
processes. This approach has specific advantages and constraints:

### What it can observe

-   **Function Invocation Time**: When a targeted function is called.
-   **Arguments**: Arguments passed to the function (for Java methods, this
    includes the `this` reference and method arguments).
-   **Instance State**: For Java methods, the state of the object instance at
    the time of invocation.

### What it cannot observe (Current Limitations)

-   **Local Variables**: Variables defined and used only within the function
    body.
-   **Argument Mutations**: Changes made to arguments during function execution.
-   **Return Values**: The value returned by the function.

## Resolution & ART Integration

UprobeStats fetches offsets for Java methods using a custom API built with the
Android Runtime (ART) called `DynamicInstrumentationManagerService`. The
implementation can be found in
`frameworks/base/services/core/java/com/android/server/os/instrumentation/DynamicInstrumentationManagerService.java`.
The integration tests (like `uprobestats-art-test`) verify this connection
explicitly without requiring a specific use case, and may evolve or be removed
in the future.

## Data Schema & Ring Buffers

The ring buffer schema used for communication between BPF programs and the
userspace daemon is defined in
`packages/modules/UprobeStats/bpf/headers/include/uprobestats_bpf_structs.h`.
The structures depend on the use case, and both the BPF programs and the
userspace daemon share the same struct definitions. The abstraction is located
in the `daemon/{core,android}/bpf_handler` files and directories.

## BPF Loader Constraints

A custom BPF loader (`bpfloader/`) is required due to Android Mainline and
system image constraints. The current loader does not support libbpf. However,
there is an active stack of changes that will fix this, enabling a migration to
the more modern loader in `/sys/bpf` (via a necessary fork).

## Security

The UprobeStats daemon relies on special privileges defined in the Android
sepolicy files to perform instrumentation tasks.

Additionally, the `UprobeStatsBridgeService` can be used by the daemon to
forward events to a privileged, preinstalled app on the device. This app is
configured by a string overlay in the system image, ensuring that only a
preinstalled app provided by the OEM will be looked up and utilized.

## Availability Matrix

The following table outlines the availability of features across Android
versions and update mechanisms:

Android Version     | Mainline Updates | Supported Features
:------------------ | :--------------- | :-----------------
26Q2 (Cinnamon Bun) | Yes              | Upcoming Features, Bridge Service
25Q2 (Baklava)      | Yes              | Some Upcoming Features, limited by platform features that are unavailable on B (e.g. Bridge Service).
Either release      | No               | No Mainline updates; features tied to platform release.

*Note: Features require Mainline updates to be delivered outside of major
platform releases.*
