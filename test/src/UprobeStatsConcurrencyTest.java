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

package com.android.uprobestats;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.Assume.assumeTrue;

import android.platform.test.flag.junit.CheckFlagsRule;
import android.platform.test.flag.junit.host.HostFlagsValueProvider;
import com.android.compatibility.common.util.VersionCodes;
import com.android.os.framework.FrameworkExtensionAtoms;
import android.cts.statsdatom.lib.AtomTestUtils;
import android.cts.statsdatom.lib.DeviceUtils;
import com.android.compatibility.common.util.CpuFeatures;
import java.util.List;
import java.util.concurrent.TimeUnit;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import com.android.tradefed.testtype.junit4.BaseHostJUnit4Test;
import com.android.tradefed.util.RunUtil;

import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(DeviceJUnit4ClassRunner.class)
public class UprobeStatsConcurrencyTest extends BaseHostJUnit4Test {

    // We choose two arbitrary configs to test baseline concurrency.
    // These can be any valid configs from the res/ directory.
    // For these tests, we use "binder" and "bitmap" as representatives.
    private static final String ARBITRARY_CONFIG_A = "binder.textproto";
    private static final String ARBITRARY_CONFIG_B = "bitmap.textproto";

    // Some configs require specific apps or triggers.
    // ARBITRARY_CONFIG_B (bitmap) requires the bitmap test app.
    private static final String BITMAP_TESTAPP_PACKAGE_NAME = "com.android.uprobestats.bitmap";

    @Rule(order = 0)
    public final CheckFlagsRule mCheckFlagsRule =
            HostFlagsValueProvider.createCheckFlagsRule(this::getDevice);

    @Rule(order = 1)
    public final UprobeStatsTestRule mUprobeStatsTestRule =
            new UprobeStatsTestRule(this::getDevice);

    @Test
    public void concurrentTasksSharingBpfMap_shouldRejectConflictingTaskWithTaskConflictError()
            throws Exception {
        assumeTrue(getDevice().getApiLevel() >= VersionCodes.CINNAMON_BUN);
        assumeTrue(CpuFeatures.isArm64(getDevice()));

        long taskId1 = 101;
        long taskId2 = 102;

        // Configure StatsD with two tasks polling the same map (using ARBITRARY_CONFIG_A).
        mUprobeStatsTestRule.configureStatsDAndStartConcurrentTasksFromSameConfig(
                getClass(),
                ARBITRARY_CONFIG_A,
                taskId1,
                taskId2,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

        // Verification:
        // 1. One task should attach successfully.
        // 2. The other task should be rejected with TaskConflict.

        // Verify one of them attached
        UprobeStatsBpfAttached attachedAtom =
                mUprobeStatsTestRule.waitForExtensionAtom(
                        UprobestatsExtensionAtoms.uprobeStatsBpfAttached,
                        atom -> atom.getTaskId() == taskId1 || atom.getTaskId() == taskId2);

        long attachedTaskId = attachedAtom.getTaskId();
        long rejectedTaskId = (attachedTaskId == taskId1) ? taskId2 : taskId1;

        // Verify the other one was rejected
        UprobeStatsInternalError errorAtom =
                mUprobeStatsTestRule.waitForExtensionAtom(
                        UprobestatsExtensionAtoms.uprobeStatsInternalError,
                        atom ->
                                atom.getTaskId() == rejectedTaskId
                                        && atom.getErrorType()
                                                == UprobeStatsInternalError.ErrorType
                                                        .ERROR_TYPE_TASK_CONFLICT);

        assertThat(errorAtom).isNotNull();
    }

    @Test
    public void
            concurrentTasksWithDifferentBpfMaps_shouldExecuteSuccessfullyAndReportIndependentAtoms()
                    throws Exception {
        assumeTrue(getDevice().getApiLevel() >= VersionCodes.CINNAMON_BUN);
        assumeTrue(CpuFeatures.isArm64(getDevice()));

        final int uid = DeviceUtils.getAppUid(getDevice(), BITMAP_TESTAPP_PACKAGE_NAME);

        // 1. Setup: Warm up the bitmap app (required for ARBITRARY_CONFIG_B)
        getDevice()
                .executeShellCommand(
                        "am start -W -n " + BITMAP_TESTAPP_PACKAGE_NAME + "/.BitmapTestActivity");
        mUprobeStatsTestRule.waitForProcess(BITMAP_TESTAPP_PACKAGE_NAME, 15, TimeUnit.SECONDS);
        getDevice().executeShellCommand("am force-stop " + BITMAP_TESTAPP_PACKAGE_NAME);
        mUprobeStatsTestRule.waitForProcessExit(BITMAP_TESTAPP_PACKAGE_NAME, 5, TimeUnit.SECONDS);

        long taskIdA = 201;
        long taskIdB = 202;

        // 2. Start UprobeStats with both arbitrary configs
        mUprobeStatsTestRule.configureStatsDAndStartConcurrentTasksFromDifferentConfigs(
                getClass(),
                ARBITRARY_CONFIG_A,
                ARBITRARY_CONFIG_B,
                taskIdA,
                taskIdB,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.ANDROID_GRAPHICS_BITMAP_ALLOCATED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.uprobeStatsInvocation, atom -> true);
        RunUtil.getDefault().sleep(AtomTestUtils.WAIT_TIME_LONG);

        // Wait for BPF A to attach (should be instant)
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_BINDER_UPROBE_EXEC_TRANSACT_INTERNAL);

        // 3. Action: Trigger BPF A event (batterystats binder call)
        getDevice().executeShellCommand("service call batterystats 1 i32 1000 i32 1");

        // 4. Action & Verification: Start the bitmap activity (triggers BPF B attachment) and
        // trigger allocations
        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(),
                        BITMAP_TESTAPP_PACKAGE_NAME,
                        "BitmapTestActivity",
                        "action",
                        "action.lmk")) {

            // Wait for BPF B to attach
            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram
                            .PROG_BITMAP_ALLOCATION_UPROBE_BITMAP_CREATION_FOR_SNAPSHOT);

            // Trigger bitmap allocations
            getDevice()
                    .executeShellCommand(
                            "am start -n "
                                    + BITMAP_TESTAPP_PACKAGE_NAME
                                    + "/.BitmapTestActivity -a action.ALLOCATE");

            // Verify daemon is running while tasks are executing
            assertThat(mUprobeStatsTestRule.isUprobeStatsRunning()).isTrue();

            // 5. Verification: Verify both atoms are emitted

            // Verify BPF A atom
            TestUprobeStatsAtomReported binderReported =
                    mUprobeStatsTestRule.waitForExtensionAtom(
                            UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                            atom -> atom.getSecondField() == 1); // Code == 1 (noteStartSensor)
            assertThat(binderReported.getFirstField()).isAtLeast(0); // Calling UID

            // Verify BPF B atom
            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.androidGraphicsBitmapAllocated,
                    reported ->
                            reported.getWidth() == 100
                                    && reported.getHeight() == 100
                                    && reported.getUid() == uid);
        }

        // Wait for uprobestats to exit
        mUprobeStatsTestRule.waitForUprobeStatsExit(90, TimeUnit.SECONDS);
    }

    @Test
    public void multipleNonConflictingTasksInParallel_shouldExecuteSuccessfullyAndReportAllAtoms()
            throws Exception {
        assumeTrue(getDevice().getApiLevel() >= VersionCodes.CINNAMON_BUN);
        assumeTrue(CpuFeatures.isArm64(getDevice()));

        // 1. Disruptive App setup
        getDevice().executeShellCommand("am force-stop com.android.uprobestats.disruptive");

        // 2. Bitmap App setup (warmup)
        final int bitmapUid = DeviceUtils.getAppUid(getDevice(), BITMAP_TESTAPP_PACKAGE_NAME);
        getDevice()
                .executeShellCommand(
                        "am start -W -n " + BITMAP_TESTAPP_PACKAGE_NAME + "/.BitmapTestActivity");
        mUprobeStatsTestRule.waitForProcess(BITMAP_TESTAPP_PACKAGE_NAME, 15, TimeUnit.SECONDS);
        getDevice().executeShellCommand("am force-stop " + BITMAP_TESTAPP_PACKAGE_NAME);
        mUprobeStatsTestRule.waitForProcessExit(BITMAP_TESTAPP_PACKAGE_NAME, 5, TimeUnit.SECONDS);

        // 3. Accessibility setup
        final String accessibilityPkg = "com.android.uprobestats.accessibility";
        getDevice()
                .executeShellCommand(
                        "settings put secure enabled_accessibility_services "
                                + accessibilityPkg
                                + "/.AccessibilityTestService");
        getDevice().executeShellCommand("settings put secure accessibility_enabled 1");
        // revoke camera permission first to ensure we can grant it later
        getDevice()
                .executeShellCommand(
                        "pm revoke " + accessibilityPkg + " android.permission.CAMERA");

        // 4. Start UprobeStats with multiple concurrent tasks, each with a different config and
        // task ID.
        List<String> configs =
                List.of(
                        "test_updateDeviceIdleTempAllowlist.textproto",
                        "test_bss_setBatteryState_artApi.textproto",
                        "disruptive_app.textproto",
                        "runtime_permission.textproto",
                        "bitmap_snapshot.textproto",
                        "binder.textproto");

        // Arbitrary unique Task IDs for this test case. They must be unique to avoid
        // interference but do not map to predefined system constants.
        List<Long> taskIds = List.of(305L, 306L, 307L, 308L, 309L, 310L);

        mUprobeStatsTestRule.configureStatsDAndStartMultipleConcurrentTasks(
                getClass(),
                configs,
                taskIds,
                FrameworkExtensionAtoms.DEVICE_IDLE_TEMP_ALLOWLIST_UPDATED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms
                        .ACCESSIBILITY_RUNTIME_PERMISSION_GRANT_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.ANDROID_GRAPHICS_BITMAP_ALLOCATION_SNAPSHOT_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.uprobeStatsInvocation, atom -> true);
        RunUtil.getDefault().sleep(AtomTestUtils.WAIT_TIME_LONG);

        // Verify BPF programs attach successfully (except Bitmap which attaches on app start)
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.UPROBE_STATS_BPF_PROGRAM_UNSPECIFIED);
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_TIMESTAMP);
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_DISRUPTIVE_APP_UPROBE_SET_COMPONENT_ENABLED_SETTING);
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_DISRUPTIVE_APP_UPROBE_BIND_SERVICE_LOCKED);
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_ACCESSIBILITY_UPROBE_GRANT_RUNTIME_PERMISSION);
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_ACCESSIBILITY_UPROBE_ACCESSIBILITY_SERVICE_CONNECTION);
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_BINDER_UPROBE_EXEC_TRANSACT_INTERNAL);

        // Verify daemon is running
        assertThat(mUprobeStatsTestRule.isUprobeStatsRunning()).isTrue();

        // 1. Device Idle
        getDevice().executeShellCommand("cmd deviceidle tempwhitelist com.android.shell");

        // 2. BatteryStats
        DeviceUtils.setChargingState(getDevice(), 2);

        // 3. Disruptive App
        getDevice()
                .executeShellCommand("pm disable com.android.uprobestats.disruptive/.TestActivity");

        // 4. Accessibility / Runtime Permission
        getDevice().executeShellCommand("am broadcast -a " + accessibilityPkg + ".TRIGGER_ACTION");
        RunUtil.getDefault().sleep(AtomTestUtils.WAIT_TIME_SHORT);
        getDevice()
                .executeShellCommand("pm grant " + accessibilityPkg + " android.permission.CAMERA");

        // 5. Binder (IBatteryStats#noteStartSensor)
        DeviceUtils.turnScreenOff(getDevice());
        DeviceUtils.turnScreenOn(getDevice());

        // 6. Bitmap Snapshot (needs to be triggered while daemon is running)
        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(),
                        BITMAP_TESTAPP_PACKAGE_NAME,
                        "BitmapTestActivity",
                        "action",
                        "action.lmk")) {

            // Wait for Bitmap BPF to attach
            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram
                            .PROG_BITMAP_ALLOCATION_UPROBE_BITMAP_CREATION_FOR_SNAPSHOT);

            // Trigger allocation
            getDevice()
                    .executeShellCommand(
                            "am start -n "
                                    + BITMAP_TESTAPP_PACKAGE_NAME
                                    + "/.BitmapTestActivity -a action.ALLOCATE");

            // Verify daemon is still running
            assertThat(mUprobeStatsTestRule.isUprobeStatsRunning()).isTrue();
        }

        // This ensures all tasks finished and AccessibilityHandler has written its atoms.
        mUprobeStatsTestRule.waitForUprobeStatsExit(90, TimeUnit.SECONDS);

        // Since daemon exited, all atoms must have been written.
        // 1. Device Idle
        mUprobeStatsTestRule.waitForExtensionAtom(
                FrameworkExtensionAtoms.deviceIdleTempAllowlistUpdated,
                reported -> reported.getReason().equals("shell"));

        // 2. BatteryStats
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                atom ->
                        atom.getFirstField() == 0
                                && atom.getSecondField() > 0
                                && atom.getThirdField() == 0);

        // 3. Disruptive App
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                atom ->
                        atom.getClassName()
                                        .equals("com.android.uprobestats.disruptive.TestActivity")
                                && atom.getPackageName()
                                        .equals("com.android.uprobestats.disruptive")
                                && atom.getNewState() == 2);

        // 4. Accessibility / Runtime Permission
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.accessibilityRuntimePermissionGrantReported,
                reported -> reported.getPermissionName().equals("android.permission.CAMERA"));

        // 5. Bitmap Snapshot
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.androidGraphicsBitmapAllocationSnapshot,
                reported -> reported.getUid() == bitmapUid);

        // 6. Binder
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                atom ->
                        atom.getFirstField() > 0
                                && atom.getSecondField() == 1
                                && atom.getThirdField() > 0);
    }
}
