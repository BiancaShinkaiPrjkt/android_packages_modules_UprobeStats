# UprobeStats Agent Instructions

This file provides explicit triggers, constraints, and workflows for AI agents
(like Gemini) working on the UprobeStats module.

## Triggers

Use this file whenever making changes to the `packages/modules/UprobeStats`
repository.

## Fast Build & Install

To avoid slow Soong reanalysis when switching between tasks, use this fast
approach to build only the module:

```bash
m com.google.android.uprobestats
adb install out/soong/.intermediates/packages/modules/UprobeStats/apex/com.android.uprobestats/android_common_com.google.android.uprobestats_com.google.android.uprobestats/com.google.android.uprobestats.apex
```

## Development Cycle

### For Cuttlefish

1.  Make changes.
2.  Build the entire system: `m`
3.  Stop existing instance: `stop_cvd`
4.  Start Cuttlefish: `launch_cvd -daemon`

### For Physical Devices

1.  Make changes.
2.  Build APEX: `m com.google.android.uprobestats`
3.  **Install APEX**:

    *   **If there are only changes in `/daemon` ** (avoids reboot):

        ```bash
        adb install --force-non-staged out/soong/.intermediates/packages/modules/UprobeStats/apex/com.android.uprobestats/android_common_com.google.android.uprobestats_com.google.android.uprobestats/com.google.android.uprobestats.apex
        ```

    *   **If the system service or BPF programs changed**:

        ```bash
        adb install out/soong/.intermediates/packages/modules/UprobeStats/apex/com.android.uprobestats/android_common_com.google.android.uprobestats_com.google.android.uprobestats/com.google.android.uprobestats.apex
        ```

        Then **reboot the device**.

## Constraints & Guidelines

-   **Device Requirements**: **Some test cases** (within `uprobestats-test`)
    require an **arm64 physical device** or a specifically configured Cuttlefish
    instance. Refer to the individual test files for specific hardware
    requirements.
-   **Language Limitation**: Instrumentation is currently limited to **Java**
    code. Native support (C/C++/Rust) is not yet available.
-   **Logging**: Enable trace logs with `adb shell setprop
    persist.log.tag.uprobestats TRACE` and view them with `adb logcat -s
    uprobestats`.

## Test Execution Matrix

When you modify files, prioritize running the correct test:

File Modified             | Test to Run                   | Notes
:------------------------ | :---------------------------- | :----
`daemon/core/`            | `atest uprobestats-core-test` | Host test, no device required. Fastest.
`bpf_progs/` or `daemon/` | `atest uprobestats-test`      | **Most important test**. End-to-end. Some cases need device.
ART integration files     | `atest uprobestats-art-test`  | Verifies ART offsets.
Java Framework/Service    | `atest CtsUprobeStatsTest`    | Verifies bridge and APIs.
