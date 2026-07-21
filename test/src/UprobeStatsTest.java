/*
 * Copyright (C) 2025 The Android Open Source Project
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

import static android.uprobestats.mainline.flags.Flags.FLAG_ENABLE_BINDER_TRANSACTION;
import static android.uprobestats.mainline.flags.Flags.FLAG_ENABLE_BITMAP_SCALED_INSTRUMENTATION;
import static android.uprobestats.mainline.flags.Flags.FLAG_ENABLE_BITMAP_SNAPSHOT;
import static android.uprobestats.mainline.flags.Flags.FLAG_UPROBESTATS_MONITOR_DISRUPTIVE_APP_ACTIVITIES;
import static com.android.uprobestats.flags.Flags.FLAG_SCREENSHOT_ABUSE_TRACKING;
import static com.android.uprobestats.flags.Flags.FLAG_GENERIC_INSTRUMENTATION;
import static com.android.uprobestats.flags.Flags.FLAG_KEEPALIVE_WAKELOCK_ABUSE;


import static com.google.common.truth.Truth.assertThat;
import static com.google.common.truth.Truth.assertWithMessage;

import static org.junit.Assume.assumeTrue;

import android.cts.statsdatom.lib.AtomTestUtils;
import android.cts.statsdatom.lib.DeviceUtils;
import android.platform.test.annotations.RequiresFlagsEnabled;
import android.platform.test.flag.junit.CheckFlagsRule;
import android.platform.test.flag.junit.host.HostFlagsValueProvider;

import com.android.compatibility.common.util.CpuFeatures;
import com.android.os.framework.FrameworkExtensionAtoms;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import com.android.tradefed.testtype.junit4.BaseHostJUnit4Test;
import com.android.tradefed.util.RunUtil;

import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.invoker.TestInformation;
import com.android.tradefed.testtype.junit4.AfterClassWithInfo;

import org.junit.After;
import org.junit.Before;
import org.junit.Ignore;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestName;
import org.junit.runner.RunWith;

import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

@RunWith(DeviceJUnit4ClassRunner.class)
public class UprobeStatsTest extends BaseHostJUnit4Test {

    private static final int CINNAMON_BUN = 37; // android.os.Build.VERSION_CODES.CINNAMON_BUN

    private static final String BATTERY_STATS_CONFIG_ART =
            "test_bss_setBatteryState_artApi.textproto";
    private static final String TEMP_ALLOWLIST_CONFIG =
            "test_updateDeviceIdleTempAllowlist.textproto";
    private static final String CONFIG_NAME = "config";
    private static final String CMD_SETPROP_UPROBESTATS = "setprop ctl.start uprobestats";
    private static final String CONFIG_DIR = "/data/misc/uprobestats-configs/";

    private static final String BITMAP_ALLOCATION_CONFIG = "bitmap.textproto";
    private static final String BITMAP_ALLOCATION_SNAPSHOT_CONFIG = "bitmap_snapshot.textproto";
    private static final String BITMAP_TESTAPP_PACKAGE_NAME = "com.android.uprobestats.bitmap";
    private static final String BINDER_TRANSACTION_CONFIG = "binder.textproto";
    private static final String WAKELOCK_TEST_APP_PACKAGE = "com.android.uprobestats.wakelock";

    /**
     * Stores the original system_server compiler filter before we force 'speed' compilation so we
     * can restore it during class cleanup.
     */
    private static String sOriginalSystemServerCompilerFilter;

    @Rule(order = 0)
    public final CheckFlagsRule mCheckFlagsRule =
            HostFlagsValueProvider.createCheckFlagsRule(this::getDevice);

    @Rule(order = 1)
    public final UprobeStatsTestRule mUprobeStatsTestRule =
            new UprobeStatsTestRule(this::getDevice);

    @Rule(order = 2)
    public final TestName mTestName = new TestName();

    @Test
    public void batteryStats_artApi() throws Exception {
        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                BATTERY_STATS_CONFIG_ART,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_TIMESTAMP);

        // Set charging state, which should invoke BatteryStatsService#setBatteryState.
        // Assumptions:
        //   - uprobestats flag is enabled
        //   - userdebug build
        //   - said method is precompiled (specified in frameworks/base/services/art-profile)
        // If this test fails, check those assumptions first.
        DeviceUtils.setChargingState(getDevice(), 2);

        // See if the atom made it
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                atom ->
                        atom.getFirstField() == 0
                                && atom.getSecondField() > 0
                                && atom.getThirdField() == 0);
    }

    @Test
    public void updateDeviceIdleTempAllowlist() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                TEMP_ALLOWLIST_CONFIG,
                FrameworkExtensionAtoms.DEVICE_IDLE_TEMP_ALLOWLIST_UPDATED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.UPROBE_STATS_BPF_PROGRAM_UNSPECIFIED);

        // Set tempallowlist
        getDevice().executeShellCommand("cmd deviceidle tempwhitelist com.android.shell");

        // See if the atom made it
        mUprobeStatsTestRule.waitForExtensionAtom(
                FrameworkExtensionAtoms.deviceIdleTempAllowlistUpdated,
                reported -> reported.getReason().equals("shell"));
    }

    @Ignore("b/517624742")
    @Test
    @RequiresFlagsEnabled({
        com.android.art.flags.Flags.FLAG_EXECUTABLE_METHOD_FILE_OFFSETS_V2,
        FLAG_ENABLE_BITMAP_SNAPSHOT,
    })
    public void bitmapAllocation() throws Exception {
        final int uid =
                setupBitmapTest(
                        BITMAP_ALLOCATION_CONFIG,
                        UprobestatsExtensionAtoms.ANDROID_GRAPHICS_BITMAP_ALLOCATED_FIELD_NUMBER);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(),
                        BITMAP_TESTAPP_PACKAGE_NAME,
                        "BitmapTestActivity",
                        "action",
                        "action.lmk")) {

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram
                            .PROG_BITMAP_ALLOCATION_UPROBE_BITMAP_CREATION_FOR_SNAPSHOT);

            // Trigger allocations now that probes are attached
            getDevice()
                    .executeShellCommand(
                            "am start -n "
                                    + BITMAP_TESTAPP_PACKAGE_NAME
                                    + "/.BitmapTestActivity -a action.ALLOCATE");

            // Wait until the uprobestats process exits.
            mUprobeStatsTestRule.waitForUprobeStatsExit(90, TimeUnit.SECONDS);

            // See if the atom made it
            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.androidGraphicsBitmapAllocated,
                    reported ->
                            reported.getWidth() == 100
                                    && reported.getHeight() == 100
                                    && reported.getUid() == uid);
        }

        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_BITMAP_ALLOCATION_UPROBE_BITMAP_CREATION_FOR_SNAPSHOT,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_BITMAP_ALLOCATION_OUTPUT);
    }

    @Ignore("b/517624742")
    @Test
    @RequiresFlagsEnabled({
        com.android.art.flags.Flags.FLAG_EXECUTABLE_METHOD_FILE_OFFSETS_V2,
        FLAG_ENABLE_BITMAP_SNAPSHOT,
    })
    public void bitmapAllocationSnapshot() throws Exception {
        final int uid =
                setupBitmapTest(
                        BITMAP_ALLOCATION_SNAPSHOT_CONFIG,
                        UprobestatsExtensionAtoms
                                .ANDROID_GRAPHICS_BITMAP_ALLOCATION_SNAPSHOT_FIELD_NUMBER);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(),
                        BITMAP_TESTAPP_PACKAGE_NAME,
                        "BitmapTestActivity",
                        "action",
                        "action.lmk")) {

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram
                            .PROG_BITMAP_ALLOCATION_UPROBE_BITMAP_CREATION_FOR_SNAPSHOT);

            // Trigger allocations now that probes are attached
            getDevice()
                    .executeShellCommand(
                            "am start -n "
                                    + BITMAP_TESTAPP_PACKAGE_NAME
                                    + "/.BitmapTestActivity -a action.ALLOCATE");

            getDevice().executeShellCommand("dumpsys meminfo " + "com.android.uprobestats.bitmap");

            // Wait until the uprobestats process exits.
            mUprobeStatsTestRule.waitForUprobeStatsExit(95, TimeUnit.SECONDS);

            // See if the atoms made it
            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.androidGraphicsBitmapAllocationSnapshot,
                    reported ->
                            reported.getSnapshotType()
                                            == AndroidGraphicsBitmapAllocationSnapshot.SnapshotType
                                                    .SNAPSHOT_TYPE_RANDOM_SAMPLE
                                    && reported.getWidth() == 48
                                    && reported.getHeight() == 48
                                    && reported.getUid() == uid);

            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.androidGraphicsBitmapAllocationSnapshot,
                    reported ->
                            reported.getSnapshotType()
                                            == AndroidGraphicsBitmapAllocationSnapshot.SnapshotType
                                                    .SNAPSHOT_TYPE_MAX_ALLOCATION_SIZE
                                    && reported.getWidth() == 48
                                    && reported.getHeight() == 48
                                    && reported.getUid() == uid
                                    && reported.getActivityName()
                                            .equals(
                                                    "com.android.uprobestats.bitmap"
                                                            + ".BitmapTestActivity"));
        }
    }

    @Ignore("b/517624742")
    @Test
    @RequiresFlagsEnabled({
        com.android.art.flags.Flags.FLAG_EXECUTABLE_METHOD_FILE_OFFSETS_V2,
        FLAG_ENABLE_BITMAP_SNAPSHOT,
        FLAG_ENABLE_BITMAP_SCALED_INSTRUMENTATION,
    })
    public void bitmapAllocationScaled() throws Exception {
        final int uid =
                setupBitmapTest(
                        BITMAP_ALLOCATION_SNAPSHOT_CONFIG,
                        UprobestatsExtensionAtoms.ANDROID_GRAPHICS_BITMAP_SCALED_FIELD_NUMBER);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(),
                        BITMAP_TESTAPP_PACKAGE_NAME,
                        "BitmapTestActivity",
                        "action",
                        "action.lmk")) {

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram
                            .PROG_BITMAP_ALLOCATION_UPROBE_BITMAP_CREATION_FOR_SNAPSHOT);

            // Trigger allocations now that probes are attached
            getDevice()
                    .executeShellCommand(
                            "am start -n "
                                    + BITMAP_TESTAPP_PACKAGE_NAME
                                    + "/.BitmapTestActivity -a action.ALLOCATE");

            getDevice().executeShellCommand("dumpsys meminfo " + "com.android.uprobestats.bitmap");

            // Wait until the uprobestats process exits.
            mUprobeStatsTestRule.waitForUprobeStatsExit(30, TimeUnit.SECONDS);

            // See if the atom made it
            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.androidGraphicsBitmapScaled,
                    reported ->
                            reported.getScaledWidth() == 321
                                    && reported.getScaledHeight() == 321
                                    && reported.getOriginalWidth() == 48
                                    && reported.getOriginalHeight() == 48
                                    && reported.getUid() == uid);
        }
    }

    @Test
    @RequiresFlagsEnabled(FLAG_ENABLE_BINDER_TRANSACTION)
    public void binderTransaction() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                BINDER_TRANSACTION_CONFIG,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_BINDER_UPROBE_EXEC_TRANSACT_INTERNAL);

        // Should trigger IBatteryStats#noteStartSensor
        DeviceUtils.turnScreenOff(getDevice());
        DeviceUtils.turnScreenOn(getDevice());

        // See if the atom made it
        TestUprobeStatsAtomReported reported =
                mUprobeStatsTestRule.waitForExtensionAtom(
                        UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                        atom -> atom.getSecondField() == 1); // Code == 1 (noteStartSensor)

        assertThat(reported.getFirstField()).isGreaterThan(0); // Calling UID
        assertThat(reported.getSecondField()).isEqualTo(1); // Code
        assertThat(reported.getThirdField()).isGreaterThan(0); // KTIME_NS

        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_BINDER_UPROBE_EXEC_TRANSACT_INTERNAL,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_BINDER_OUTPUT_BUF);

        // TODO(b/413078491): use the test infra from UprobeStats/test/cts to assert that the
        // correct events were enqueued to the event service (although a unit test does already
        // check this, and the self metrics test that the bpf was successfully attached and produced
        // events).
    }

    private static final String TEST_MALWARE_SIGNAL_CONFIG = "disruptive_app.textproto";
    private static final String RESOLVE_PROCESS_FRAMEWORK_CONFIG =
            "resolve_process_framework.textproto";
    private static final String RESOLVE_PROCESS_CUSTOM_CONFIG = "resolve_process_custom.textproto";
    private static final String GENERIC_INSTRUMENTATION_PRIMITIVE_ARGS_CONFIG =
            "generic_instrumentation_primitive_args.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_PRIMITIVE_ARGS_CONFIG =
            "generic_instrumentation_v2_primitive_args.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_STRINGS_CONFIG =
            "generic_instrumentation_v2_strings.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_ARRAYS_CONFIG =
            "generic_instrumentation_v2_arrays.textproto";
    private static final String GENERIC_INSTRUMENTATION_PRIMITIVE_ARGS_AOT_CONFIG =
            "generic_instrumentation_primitive_args_aot.textproto";
    private static final String GENERIC_INSTRUMENTATION_JIT_CROSSTALK_CONFIG =
            "generic_instrumentation_jit_crosstalk.textproto";
    private static final String TEST_APK_PACKAGE_NAME = "com.android.uprobestats.testapk";
    private static final String TEST_APK_ACTIVITY_NAME = "InstrumentationTestActivity";
    private static final String TEST_APK_COMPONENT_NAME =
            TEST_APK_PACKAGE_NAME + "/." + TEST_APK_ACTIVITY_NAME;
    private static final String ACTION_TRIGGER_FRAMEWORK =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_FRAMEWORK";
    private static final String ACTION_TRIGGER_CUSTOM = TEST_APK_PACKAGE_NAME + ".TRIGGER_CUSTOM";
    private static final String ACTION_TRIGGER_PRIMITIVES =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_PRIMITIVES";
    private static final String ACTION_TRIGGER_PRIMITIVES_AOT =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_PRIMITIVES_AOT";
    private static final String ACTION_TRIGGER_PRIMITIVES_JIT =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_PRIMITIVES_JIT";
    private static final String ACTION_TRIGGER_PRIMITIVES_JIT2 =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_PRIMITIVES_JIT2";
    private static final String ACTION_TRIGGER_PRIMITIVES_BOTH =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_PRIMITIVES_BOTH";
    private static final String ACTION_TRIGGER_STRINGS =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_STRINGS";
    private static final String ACTION_TRIGGER_ARRAYS =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_ARRAYS";
    private static final String EXTRA_INT_VAL = "intVal";
    private static final String EXTRA_BOOL_VAL = "boolVal";
    private static final String EXTRA_LONG_VAL = "longVal";
    private static final String EXTRA_STRING_VAL = "stringVal";
    private static final String EXTRA_ARRAY_VAL = "arrayVal";

    @Test
    @RequiresFlagsEnabled(FLAG_UPROBESTATS_MONITOR_DISRUPTIVE_APP_ACTIVITIES)
    public void disruptiveAppActivity() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        // Ensure the target app is not running
        getDevice().executeShellCommand("am force-stop com.android.uprobestats.disruptive");

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                TEST_MALWARE_SIGNAL_CONFIG,
                UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.BIND_SERVICE_LOCKED_WITH_BAL_FLAGS_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.DISABLED_LAUNCHER_ACTIVITY_UIDS_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms
                        .BIND_SERVICE_LOCKED_WITH_BAL_FLAGS_UIDS_REPORTED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_DISRUPTIVE_APP_UPROBE_SET_COMPONENT_ENABLED_SETTING);
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_DISRUPTIVE_APP_UPROBE_BIND_SERVICE_LOCKED);

        // enable and disable a non-launcher component
        getDevice()
                .executeShellCommand(
                        "pm disable" + " com.android.uprobestats.disruptive/.TestActivity");
        getDevice()
                .executeShellCommand(
                        "pm enable" + " com.android.uprobestats.disruptive/.TestActivity");

        // enable and disable a launcher component
        getDevice()
                .executeShellCommand(
                        "pm disable" + " com.android.uprobestats.disruptive/.TestLauncherActivity");
        getDevice()
                .executeShellCommand(
                        "pm enable" + " com.android.uprobestats.disruptive/.TestLauncherActivity");

        getDevice()
                .executeShellCommand(
                        "am start -n" + " com.android.uprobestats.disruptive/.TestActivity");

        // See if the atoms made it
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                atom ->
                        atom.getClassName()
                                        .equals("com.android.uprobestats.disruptive.TestActivity")
                                && atom.getPackageName()
                                        .equals("com.android.uprobestats.disruptive")
                                && atom.getNewState() == 2
                                && atom.getCallingPackageName().equals("shell")
                                && !atom.getIsLauncherActivity());

        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                atom ->
                        atom.getClassName()
                                        .equals(
                                                "com.android.uprobestats.disruptive.TestLauncherActivity")
                                && atom.getPackageName()
                                        .equals("com.android.uprobestats.disruptive")
                                && atom.getNewState() == 2
                                && atom.getCallingPackageName().equals("shell")
                                && atom.getIsLauncherActivity());

        DisabledLauncherActivityUidsReported disabledLauncherActivityUidsReported =
                mUprobeStatsTestRule
                        .getExtensionAtoms(
                                UprobestatsExtensionAtoms.disabledLauncherActivityUidsReported)
                        .findFirst()
                        .get();
        assertThat(disabledLauncherActivityUidsReported.getCallingUid()).isEqualTo(2000); // shell
        assertThat(disabledLauncherActivityUidsReported.getDisabledActivityUid()).isGreaterThan(0);

        BindServiceLockedWithBalFlagsReported balReported =
                mUprobeStatsTestRule
                        .getExtensionAtoms(
                                UprobestatsExtensionAtoms.bindServiceLockedWithBalFlagsReported)
                        .findFirst()
                        .get();
        assertThat(balReported.getCallingPackageName())
                .isEqualTo("com.android.uprobestats.disruptive");
        assertThat(balReported.getFlags())
                .isEqualTo(1048576); // Context.BIND_ALLOW_BACKGROUND_ACTIVITY_STARTS
        assertThat(balReported.getIntentPackageName()).isEqualTo("");
        assertThat(balReported.getIntentAction()).isEqualTo("");
        assertThat(balReported.getIntentComponentNamePackage()).isNotEmpty();
        assertThat(balReported.getIntentComponentNameClass()).isNotEmpty();

        BindServiceLockedWithBalFlagsUidsReported balUidsReported =
                mUprobeStatsTestRule
                        .getExtensionAtoms(
                                UprobestatsExtensionAtoms.bindServiceLockedWithBalFlagsUidsReported)
                        .findFirst()
                        .get();
        assertThat(balUidsReported.getBinderUid()).isGreaterThan(0);
        assertThat(balUidsReported.getBindeeUid()).isGreaterThan(0);

        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_DISRUPTIVE_APP_UPROBE_SET_COMPONENT_ENABLED_SETTING,
                UprobeStatsBpfMapPath
                        .BPF_MAP_PATH_DISRUPTIVE_APP_COMPONENT_ENABLED_SETTING_OUTPUT_BUF);

        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_DISRUPTIVE_APP_UPROBE_BIND_SERVICE_LOCKED,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_DISRUPTIVE_APP_BIND_SERVICE_LOCKED_OUTPUT_BUF);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_UPROBESTATS_MONITOR_DISRUPTIVE_APP_ACTIVITIES)
    public void disruptiveAppActivity_utf16IntentAction() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        final String utf16Action = "テスト文字列🚀";

        // Ensure the target app is not running
        getDevice().executeShellCommand("am force-stop com.android.uprobestats.disruptive");

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                TEST_MALWARE_SIGNAL_CONFIG,
                UprobestatsExtensionAtoms.BIND_SERVICE_LOCKED_WITH_BAL_FLAGS_REPORTED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_DISRUPTIVE_APP_UPROBE_BIND_SERVICE_LOCKED);

        getDevice()
                .executeShellCommand(
                        "am start -n com.android.uprobestats.disruptive/.TestActivity "
                                + "--es test_action "
                                + utf16Action);

        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.bindServiceLockedWithBalFlagsReported,
                atom ->
                        atom.getCallingPackageName().equals("com.android.uprobestats.disruptive")
                                && atom.getIntentAction().equals(utf16Action));
    }

    @Test
    public void apkProcess_frameworkMethod() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);
        genericInstrumentationTest(
                RESOLVE_PROCESS_FRAMEWORK_CONFIG,
                ACTION_TRIGGER_FRAMEWORK,
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_TIMESTAMP,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_CALL_TIMESTAMP_BUF,
                null);
    }

    @Test
    public void apkProcess_apkMethod() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);
        genericInstrumentationTest(
                RESOLVE_PROCESS_CUSTOM_CONFIG,
                ACTION_TRIGGER_CUSTOM,
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_TIMESTAMP,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_CALL_TIMESTAMP_BUF,
                null);
    }

    @Test
    public void apkProcess_genericInstrumentation_primitiveArgs() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);
        genericInstrumentationTest(
                GENERIC_INSTRUMENTATION_PRIMITIVE_ARGS_CONFIG,
                ACTION_TRIGGER_PRIMITIVES,
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_DETAIL,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_CALL_DETAIL_BUF,
                new ExpectedValues(123, true, 456L));
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_primitiveArgs() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        getDevice().executeShellCommand(
                "pm compile -m speed-profile -f " + TEST_APK_PACKAGE_NAME);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(), TEST_APK_PACKAGE_NAME, TEST_APK_ACTIVITY_NAME, null, null)) {

            mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                    getClass(),
                    GENERIC_INSTRUMENTATION_V2_PRIMITIVE_ARGS_CONFIG,
                    UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL);

            String command = "am start -n " + TEST_APK_COMPONENT_NAME
                    + " -e action " + ACTION_TRIGGER_PRIMITIVES
                    + " --ei intVal 123 --ez boolVal true --el longVal 456";
            getDevice().executeShellCommand(command);

            // Verify with V2 non-sequential mapping:
            // parameter 0 (int 123) -> field 2
            // parameter 1 (bool true) -> field 1
            // parameter 2 (long 456) -> field 3
            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                    atom ->
                            atom.getFirstField() == 1L
                                    && atom.getSecondField() == 123L
                                    && atom.getThirdField() == 456L);

            mUprobeStatsTestRule.assertSelfMetricsReported(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL,
                    UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_V2_CALL_DETAIL_BUF,
                    atom -> assertThat(atom.getEventsCount()).isEqualTo(1L));
        }
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_strings() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        getDevice().executeShellCommand(
                "pm compile -m speed-profile -f " + TEST_APK_PACKAGE_NAME);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(), TEST_APK_PACKAGE_NAME, TEST_APK_ACTIVITY_NAME, null, null)) {

            mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                    getClass(),
                    GENERIC_INSTRUMENTATION_V2_STRINGS_CONFIG,
                    UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER);

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL);

            String command = "am start -n " + TEST_APK_COMPONENT_NAME
                    + " -e action " + ACTION_TRIGGER_STRINGS
                    + " -e stringVal hello_uprobestats";
            getDevice().executeShellCommand(command);

            // We use SetComponentEnabledSettingReported (Atom 1018) here because
            // TestUprobeStatsAtomReported (Atom 915) only defines integer fields.
            // SetComponentEnabledSettingReported field 1 (package_name) is a string field,
            // which allows us to cleanly verify end-to-end String argument extraction
            // without modifying platform logging schemas.
            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                    atom ->
                            atom.getPackageName().equals("hello_uprobestats"));

            mUprobeStatsTestRule.assertSelfMetricsReported(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL,
                    UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_V2_CALL_DETAIL_BUF,
                    atom -> assertThat(atom.getEventsCount()).isEqualTo(1L));
        }
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_arrays() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        getDevice().executeShellCommand(
                "pm compile -m speed-profile -f " + TEST_APK_PACKAGE_NAME);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(), TEST_APK_PACKAGE_NAME, TEST_APK_ACTIVITY_NAME, null, null)) {

            mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                    getClass(),
                    GENERIC_INSTRUMENTATION_V2_ARRAYS_CONFIG,
                    UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER);

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL);

            // Trigger with hex string "41424344" which is converted to ASCII/UTF-8 byte[] {'A', 'B', 'C', 'D'} (65, 66, 67, 68)
            String command = "am start -n " + TEST_APK_COMPONENT_NAME
                    + " -e action " + ACTION_TRIGGER_ARRAYS
                    + " -e arrayVal 41424344";
            getDevice().executeShellCommand(command);

            // We use SetComponentEnabledSettingReported (Atom 1018) here because
            // TestUprobeStatsAtomReported (Atom 915) only defines integer fields.
            // Because Protocol Buffers uses Wire Type 2 (LENGTH_DELIMITED) for both string
            // and bytes fields, logging an ASCII/UTF-8 byte[] {'A', 'B', 'C', 'D'} allows us
            // to cleanly verify end-to-end array argument extraction against field 1
            // (package_name) without modifying platform logging schemas.
            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                    atom -> atom.getPackageName().equals("ABCD"));

            mUprobeStatsTestRule.assertSelfMetricsReported(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL,
                    UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_V2_CALL_DETAIL_BUF,
                    atom -> assertThat(atom.getEventsCount()).isEqualTo(1L));
        }
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_jitCrossTalk() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(), TEST_APK_PACKAGE_NAME, TEST_APK_ACTIVITY_NAME, null, null)) {

            mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                    getClass(),
                    GENERIC_INSTRUMENTATION_JIT_CROSSTALK_CONFIG,
                    UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_DETAIL);

            // 1. Trigger Phase A: Method A only (calls testPrimitiveArgs once)
            String cmdA =
                    "am start -n "
                            + TEST_APK_COMPONENT_NAME
                            + " -e action "
                            + ACTION_TRIGGER_PRIMITIVES
                            + " --ei "
                            + EXTRA_INT_VAL
                            + " 101"
                            + " --ez "
                            + EXTRA_BOOL_VAL
                            + " true"
                            + " --el "
                            + EXTRA_LONG_VAL
                            + " 1001";
            getDevice().executeShellCommand(cmdA);

            RunUtil.getDefault().sleep(500);

            // 2. Trigger Phase B: Method B only (calls testPrimitiveArgsJit2 once)
            String cmdB =
                    "am start -n "
                            + TEST_APK_COMPONENT_NAME
                            + " -e action "
                            + ACTION_TRIGGER_PRIMITIVES_JIT2
                            + " --ei "
                            + EXTRA_INT_VAL
                            + " 202"
                            + " --ez "
                            + EXTRA_BOOL_VAL
                            + " false"
                            + " --el "
                            + EXTRA_LONG_VAL
                            + " 2002";
            getDevice().executeShellCommand(cmdB);

            RunUtil.getDefault().sleep(500);

            // 3. Trigger Phase C: Both Methods in sequence
            String cmdBoth =
                    "am start -n "
                            + TEST_APK_COMPONENT_NAME
                            + " -e action "
                            + ACTION_TRIGGER_PRIMITIVES_BOTH
                            + " --ei "
                            + EXTRA_INT_VAL
                            + " 303"
                            + " --ez "
                            + EXTRA_BOOL_VAL
                            + " true"
                            + " --el "
                            + EXTRA_LONG_VAL
                            + " 3003";
            getDevice().executeShellCommand(cmdBoth);

            // 4. Synchronously wait & assert that all 4 unique parameter-isolated execution atoms are reported.
            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                    atom ->
                            atom.getFirstField() == 101L
                                    && atom.getSecondField() == 1L
                                    && atom.getThirdField() == 1001L);

            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                    atom ->
                            atom.getFirstField() == 202L
                                    && atom.getSecondField() == 0L
                                    && atom.getThirdField() == 2002L);

            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                    atom ->
                            atom.getFirstField() == 303L
                                    && atom.getSecondField() == 1L
                                    && atom.getThirdField() == 3003L);

            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                    atom ->
                            atom.getFirstField() == 404L
                                    && atom.getSecondField() == 0L
                                    && atom.getThirdField() == 4004L);

            // Wait for uprobestats process to complete and exit fully
            mUprobeStatsTestRule.waitForUprobeStatsExit(30, TimeUnit.SECONDS);

            // Assert that EXACTLY 4 atoms in total of this type were reported
            long reportedAtomsCount =
                    mUprobeStatsTestRule
                            .getExtensionAtoms(
                                    UprobestatsExtensionAtoms.testUprobestatsAtomReported)
                            .count();
            assertThat(reportedAtomsCount).isEqualTo(4L);

            // Double-check BPF self-telemetry records exactly 4 events polled in total
            mUprobeStatsTestRule.assertSelfMetricsReported(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_DETAIL,
                    UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_CALL_DETAIL_BUF,
                    atom -> assertThat(atom.getEventsCount()).isEqualTo(4L));
        }
    }

    @Test
    public void apkProcess_genericInstrumentation_primitiveArgsAot() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);
        genericInstrumentationTest(
                GENERIC_INSTRUMENTATION_PRIMITIVE_ARGS_AOT_CONFIG,
                ACTION_TRIGGER_PRIMITIVES_AOT,
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_DETAIL,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_CALL_DETAIL_BUF,
                new ExpectedValues(123, true, 456L));
    }

    @Test
    public void apkProcess_genericInstrumentation_primitiveArgs_negative() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);
        genericInstrumentationTest(
                GENERIC_INSTRUMENTATION_PRIMITIVE_ARGS_CONFIG,
                ACTION_TRIGGER_PRIMITIVES,
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_DETAIL,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_CALL_DETAIL_BUF,
                new ExpectedValues(-123, false, -456L));
    }

    @Test
    public void apkProcess_genericInstrumentation_primitiveArgsAot_negative() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);
        genericInstrumentationTest(
                GENERIC_INSTRUMENTATION_PRIMITIVE_ARGS_AOT_CONFIG,
                ACTION_TRIGGER_PRIMITIVES_AOT,
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_DETAIL,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_CALL_DETAIL_BUF,
                new ExpectedValues(-123, false, -456L));
    }

    @Test
    public void accessibilityRuntimePermission() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        ensureSystemServerCompiledIfX86();

        final String testAppPackage = "com.android.uprobestats.accessibility";
        final String triggerAction = testAppPackage + ".TRIGGER_ACTION";

        // Enable accessibility service for the test app
        getDevice()
                .executeShellCommand(
                        "settings put secure enabled_accessibility_services "
                                + testAppPackage
                                + "/.AccessibilityTestService");
        getDevice().executeShellCommand("settings put secure accessibility_enabled 1");

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                "runtime_permission.textproto",
                UprobestatsExtensionAtoms
                        .ACCESSIBILITY_RUNTIME_PERMISSION_GRANT_REPORTED_FIELD_NUMBER);

        // Wait for BPF to attach
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_ACCESSIBILITY_UPROBE_GRANT_RUNTIME_PERMISSION);

        // Trigger accessibility event (gesture/transaction)
        getDevice().executeShellCommand("am broadcast -a " + triggerAction);

        // Wait a bit for the event to be processed
        RunUtil.getDefault().sleep(AtomTestUtils.WAIT_TIME_SHORT);

        // Grant runtime permission (must be last step)
        getDevice()
                .executeShellCommand("pm grant " + testAppPackage + " android.permission.CAMERA");

        // Assert metrics reported
        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_ACCESSIBILITY_UPROBE_GRANT_RUNTIME_PERMISSION,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_ACCESSIBILITY_OUTPUT_BUF);

        // See if the atom made it
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.accessibilityRuntimePermissionGrantReported,
                reported ->
                        reported.getPermissionName().equals("android.permission.CAMERA")
                                && reported.getPrecedingAccessibilityServiceConnectionCodeCount()
                                        > 0);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_SCREENSHOT_ABUSE_TRACKING)
    public void accessibilityScreenshotTransactions() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        ensureSystemServerCompiledIfX86();

        final String testAppPackage = "com.android.uprobestats.accessibility";
        final String actionTakeScreenshot = testAppPackage + ".TAKE_SCREENSHOT";
        final String actionTakeScreenshotOfWindow = testAppPackage + ".TAKE_SCREENSHOT_OF_WINDOW";
        final String actionGlobalAction = testAppPackage + ".GLOBAL_ACTION_TAKE_SCREENSHOT";

        // Enable accessibility service for the test app
        getDevice()
                .executeShellCommand(
                        "settings put secure enabled_accessibility_services "
                                + testAppPackage
                                + "/.AccessibilityTestService");
        getDevice().executeShellCommand("settings put secure accessibility_enabled 1");
        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                "screenshot.textproto",
                UprobestatsExtensionAtoms
                        .TAKE_SCREENSHOT_BY_ACCESSIBILITY_SERVICE_REPORTED_FIELD_NUMBER);

        // Wait for BPF to attach
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_ACCESSIBILITY_UPROBE_ACCESSIBILITY_SERVICE_CONNECTION);
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_ACCESSIBILITY_UPROBE_PERFORM_GLOBAL_ACTION);

        // Trigger 1: Take Screenshot (Direct)
        getDevice().executeShellCommand("am broadcast -a " + actionTakeScreenshot);

        // Verify 1
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.takeScreenshotByAccessibilityServiceReported,
                reported -> reported.getAction()
                        == TakeScreenshotByAccessibilityServiceReported.ScreenshotAction
                                .SCREENSHOT_ACTION_TAKE_SCREENSHOT);

        // Trigger 2: Take Screenshot of Window
        getDevice().executeShellCommand("am broadcast -a " + actionTakeScreenshotOfWindow);

        // Verify 2
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.takeScreenshotByAccessibilityServiceReported,
                reported -> reported.getAction()
                        == TakeScreenshotByAccessibilityServiceReported.ScreenshotAction
                                .SCREENSHOT_ACTION_TAKE_SCREENSHOT_OF_WINDOW);

        // Trigger 3: Global Action Take Screenshot
        getDevice().executeShellCommand("am broadcast -a " + actionGlobalAction);

        // Verify 3
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.takeScreenshotByAccessibilityServiceReported,
                reported -> reported.getAction()
                        == TakeScreenshotByAccessibilityServiceReported.ScreenshotAction
                                .SCREENSHOT_ACTION_GLOBAL_ACTION_TAKE_SCREENSHOT);

        // Assert self metrics reported
        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_ACCESSIBILITY_UPROBE_ACCESSIBILITY_SERVICE_CONNECTION,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_ACCESSIBILITY_OUTPUT_BUF);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_KEEPALIVE_WAKELOCK_ABUSE)
    public void keepaliveWakelockAbuse_highFrequency() throws Exception {
        runWakelockAbuseTest(
                "HIGH_FREQUENCY",
                "keepalive.textproto",
                SuspiciousWakelockBehaviorReported.BehaviorType
                        .BEHAVIOR_TYPE_HIGH_FREQUENCY_ACQUISITION,
                50);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_KEEPALIVE_WAKELOCK_ABUSE)
    public void keepaliveWakelockAbuse_longHeld() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        ensureSystemServerCompiledIfX86();

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                "keepalive.textproto",
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

        // Wait for BPF to attach
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_KEEPALIVE_UPROBE_ACQUIRE_WAKE_LOCK_INTERNAL);

        // Trigger wakelock abuse pattern
        triggerWakelockAbuse("LONG_HELD");

        // Wait until the uprobestats process exits (duration is 30s in config)
        mUprobeStatsTestRule.waitForUprobeStatsExit(40, TimeUnit.SECONDS);

        // Release all locks at the end to clean up
        triggerWakelockAbuse("RELEASE_ALL");

        // Verify event count in self-metrics (we only expect 1 event)
        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_KEEPALIVE_UPROBE_ACQUIRE_WAKE_LOCK_INTERNAL,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_KEEPALIVE_OUTPUT_BUF,
                atom -> assertThat(atom.getEventsCount()).isAtLeast(1L));

        // Note: We cannot verify SuspiciousWakelockBehaviorReported atom for LONG_HELD
        // because it has a 10-minute threshold in the daemon, which is too long for a test.
    }

    @Test
    @RequiresFlagsEnabled(FLAG_KEEPALIVE_WAKELOCK_ABUSE)
    public void keepaliveWakelockAbuse_multipleSimultaneous() throws Exception {
        runWakelockAbuseTest(
                "MULTIPLE_SIMULTANEOUS",
                "keepalive.textproto",
                SuspiciousWakelockBehaviorReported.BehaviorType
                        .BEHAVIOR_TYPE_MULTIPLE_SIMULTANEOUS_LOCKS,
                10);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_KEEPALIVE_WAKELOCK_ABUSE)
    public void keepaliveWakelockAbuse_cycling() throws Exception {
        runWakelockAbuseTest(
                "CYCLING",
                "keepalive_cycling.textproto",
                SuspiciousWakelockBehaviorReported.BehaviorType.BEHAVIOR_TYPE_CYCLING_WAKELOCKS,
                10);
    }

    private void runWakelockAbuseTest(
            String action,
            String configName,
            SuspiciousWakelockBehaviorReported.BehaviorType expectedBehaviorType,
            long minExpectedEventCount)
            throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        ensureSystemServerCompiledIfX86();

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                configName,
                UprobestatsExtensionAtoms.SUSPICIOUS_WAKELOCK_BEHAVIOR_REPORTED_FIELD_NUMBER);

        // Wait for BPF to attach
        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_KEEPALIVE_UPROBE_ACQUIRE_WAKE_LOCK_INTERNAL);

        // Trigger wakelock abuse pattern
        DeviceUtils.turnScreenOn(getDevice());
        triggerWakelockAbuse(action);

        // Wait until the uprobestats process exits (duration is 30s in config)
        mUprobeStatsTestRule.waitForUprobeStatsExit(40, TimeUnit.SECONDS);

        // Release all locks at the end to clean up
        triggerWakelockAbuse("RELEASE_ALL");

        // 1. Verify event count in self-metrics
        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_KEEPALIVE_UPROBE_ACQUIRE_WAKE_LOCK_INTERNAL,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_KEEPALIVE_OUTPUT_BUF,
                atom -> assertThat(atom.getEventsCount()).isAtLeast(minExpectedEventCount));

        // 2. Verify that the specific atom was reported
        final int appUid = DeviceUtils.getAppUid(getDevice(), WAKELOCK_TEST_APP_PACKAGE);
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.suspiciousWakelockBehaviorReported,
                atom -> atom.getBehaviorType() == expectedBehaviorType && atom.getUid() == appUid);
    }

    private void triggerWakelockAbuse(String action) throws Exception {
        getDevice()
                .executeShellCommand(
                        "am start -n " + WAKELOCK_TEST_APP_PACKAGE + "/.MainActivity -a " + action);
    }

    private void ensureSystemServerCompiledIfX86() throws Exception {
        // We only need to compile system_server on x86 Cuttlefish emulators where
        // ART JIT is not supported. On ARM64 devices, method offsets exist by default,
        // so we skip this expensive compilation and soft reboot entirely.
        final boolean isCuttlefish = !CpuFeatures.isArm64(getDevice());
        if (!isCuttlefish) {
            return;
        }
        assumeTrue(
                "Device must support adb root to compile system_server",
                getDevice().enableAdbRoot());
        if (sOriginalSystemServerCompilerFilter != null) {
            return; // Already compiled in a previous test of this class run
        }
        ITestDevice device = getDevice();
        final String originalFilter =
                device.executeShellCommand("getprop dalvik.vm.systemservercompilerfilter").trim();
        // We fallback to "speed-profile" if the original property key is unset (empty).
        // This is because 'setprop' and 'odrefresh' shell commands require non-empty arguments
        // to avoid syntax crashes during cleanup, and "speed-profile" is the standard default.
        sOriginalSystemServerCompilerFilter =
                originalFilter.isEmpty() ? "speed-profile" : originalFilter;
        device.executeShellCommand("su root setprop dalvik.vm.systemservercompilerfilter speed");
        device.executeShellCommand(
                "su root /apex/com.android.art/bin/odrefresh "
                        + "--system-server-compiler-filter=speed --force-compile");
        // RATIONALE FOR SOFT REBOOT OVER COLD REBOOT:
        // We deliberately perform a Zygote/userspace runtime soft reboot ("ctl.restart zygote")
        // rather than a full cold device reboot ("adb reboot") for three critical reasons:
        //
        // 1. LATENCY: A full emulator/device kernel cold reboot on cloud presubmit pools
        //    (like Treehugger) takes 1.5 to 3 minutes. A soft Zygote reboot takes only 10 to 15
        //    seconds, achieving a >90% execution speedup crucial for developer productivity.
        // 2. MINIMAL VIABLE ACTION: The target goal of this compilation phase is strictly
        //    to discard the active class loader inside system_server and force the userspace JVM
        //    to map in the newly AOT-compiled system server dex/oat files generated by
        //    'odrefresh'. Restoring Zygote is entirely sufficient to reload the classloader;
        //    cold-booting kernel-level drivers or native Unix daemons is entirely redundant.
        // 3. ADB ROBUSTNESS: Cold reboots tear down remote guest virtual USB/ADB interfaces.
        //    Establishing new ADB connections under heavily loaded cloud VMs is a frequent
        //    source of flaky "DeviceNotAvailableException" errors. Soft reboots preserve the
        //    guest OS kernel and 'adbd', ensuring highly stable test execution.
        device.executeShellCommand("su root setprop dev.bootcomplete 0");
        device.executeShellCommand("su root setprop ctl.restart zygote");

        // RATIONALE FOR SYSTEM READINESS POLLING:
        // TradeFed's built-in "device.waitForBootComplete()" queries the device's AOSP boot
        // property ("sys.boot_completed").
        //
        // Because we soft rebooted Zygote, the Linux kernel stayed alive and "sys.boot_completed"
        // remains at '1' from the initial boot. Under typical rules, "waitForBootComplete" would
        // return instantly without waiting for the new userspace JVM runtime to actually start.
        // Setting "dev.bootcomplete" to '0' acts as a custom wait target for older platforms,
        // but we must implement a deterministic wait to ensure system_server has finished booting.
        boolean success = device.waitForBootComplete(TimeUnit.MINUTES.toMillis(3));
        assertWithMessage("Soft reboot didn't complete in 3m").that(success).isTrue();

        // RATIONALE FOR OPTION B POLLING (Package Manager):
        // Static sleeps (e.g. sleep(10000)) are a known anti-pattern; they waste
        // time on fast systems and cause flaky failures on slowed systems under
        // peak CPU contention.
        //
        // We poll system readiness using "pm path com.android.shell" to query the
        // PackageManagerService (PMS). We choose this rather than broad "dumpsys
        // package" or "dumpsys activity" checks to:
        //
        // 1. AVOID LARGE I/O OVERHEAD: Dumpsys commands print megabytes of text,
        //    wasting guest/host I/O when polled frequently in a loop. PMS "path"
        //    commands are extremely lightweight.
        // 2. GENERAL RELIABILITY: PackageManagerService is the core database of
        //    system_server. Nearly all background services rely on PMS for
        //    permission, component, and package resolution during late boot phases.
        //    If PMS binder IPC is responsive and successfully resolves the Shell
        //    package path, it is a highly general indicator that the entire
        //    SystemServer binder bus has settled and is ready to handle requests.
        boolean servicesReady = false;
        for (int i = 0; i < 30; i++) {
            String output = device.executeShellCommand("pm path com.android.shell");
            if (output != null && output.contains("package:")) {
                servicesReady = true;
                break;
            }
            RunUtil.getDefault().sleep(1000);
        }
        assertWithMessage(
                        "PackageManagerService failed to become responsive within 30 seconds"
                                + " after soft reboot")
                .that(servicesReady)
                .isTrue();
    }


    @AfterClassWithInfo
    public static void afterClassWithInfo(TestInformation testInfo) throws Exception {
        if (sOriginalSystemServerCompilerFilter != null) {
            ITestDevice device = testInfo.getDevice();
            assertWithMessage("Failed to enable adb root for cleanup")
                    .that(device.enableAdbRoot())
                    .isTrue();
            device.executeShellCommand(
                    "su root setprop dalvik.vm.systemservercompilerfilter "
                            + sOriginalSystemServerCompilerFilter);
            device.executeShellCommand(
                    "su root /apex/com.android.art/bin/odrefresh "
                            + "--system-server-compiler-filter="
                            + sOriginalSystemServerCompilerFilter
                            + " --force-compile");
            device.executeShellCommand("su root setprop dev.bootcomplete 0");
            device.executeShellCommand("su root setprop ctl.restart zygote");
            device.waitForBootComplete(TimeUnit.MINUTES.toMillis(3));
            sOriginalSystemServerCompilerFilter = null;
        }
    }

    private int setupBitmapTest(String configName, int fieldNumber) throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        final int uid = DeviceUtils.getAppUid(getDevice(), BITMAP_TESTAPP_PACKAGE_NAME);

        // Warm-up launch (triggering dex2oat, verification, etc.)
        getDevice()
                .executeShellCommand(
                        "am start -W -n " + BITMAP_TESTAPP_PACKAGE_NAME + "/.BitmapTestActivity");
        mUprobeStatsTestRule.waitForProcess(BITMAP_TESTAPP_PACKAGE_NAME, 15, TimeUnit.SECONDS);

        // Now kill the app to make sure we restart it cleanly
        getDevice().executeShellCommand("am force-stop " + BITMAP_TESTAPP_PACKAGE_NAME);
        mUprobeStatsTestRule.waitForProcessExit(BITMAP_TESTAPP_PACKAGE_NAME, 5, TimeUnit.SECONDS);

        // Only now should we start
        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(), configName, fieldNumber);
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.uprobeStatsInvocation, atom -> true);

        // Give uprobestats time to trigger the process observer
        RunUtil.getDefault().sleep(AtomTestUtils.WAIT_TIME_LONG);

        return uid;
    }

    private void genericInstrumentationTest(
            String config,
            String action,
            UprobeStatsBpfProgram bpfProgram,
            UprobeStatsBpfMapPath bpfMapPath,
            ExpectedValues expectedValues)
            throws Exception {
        getDevice().executeShellCommand(
                "pm compile -m speed-profile -f " + TEST_APK_PACKAGE_NAME);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(), TEST_APK_PACKAGE_NAME, TEST_APK_ACTIVITY_NAME, null, null)) {

            mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                    getClass(),
                    config,
                    UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

            mUprobeStatsTestRule.waitForBpfAttachment(bpfProgram);

            StringBuilder command =
                    new StringBuilder("am start -n ")
                            .append(TEST_APK_COMPONENT_NAME)
                            .append(" -e action ")
                            .append(action);
            if (expectedValues != null) {
                command.append(" --ei ")
                        .append(EXTRA_INT_VAL)
                        .append(" ")
                        .append(expectedValues.intVal)
                        .append(" --ez ")
                        .append(EXTRA_BOOL_VAL)
                        .append(" ")
                        .append(expectedValues.boolVal)
                        .append(" --el ")
                        .append(EXTRA_LONG_VAL)
                        .append(" ")
                        .append(expectedValues.longVal);
            }

            getDevice().executeShellCommand(command.toString());

            if (expectedValues != null) {
                // See if the atom made it
                mUprobeStatsTestRule.waitForExtensionAtom(
                        UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                        atom ->
                                atom.getFirstField()
                                                == Integer.toUnsignedLong(expectedValues.intVal)
                                        && atom.getSecondField() == (expectedValues.boolVal ? 1 : 0)
                                        && atom.getThirdField() == expectedValues.longVal);
            }

            mUprobeStatsTestRule.assertSelfMetricsReported(
                    bpfProgram,
                    bpfMapPath,
                    atom -> assertThat(atom.getEventsCount()).isEqualTo(1L));
        }
    }

    private boolean isLibbpfEnabled() throws Exception {
        // We use the presence of Binder.bpf as a proxy to determine if the device
        // was built with RELEASE_UPROBESTATS_LIBBPF=true. This is a temporary
        // workaround until all BPFs are migrated and the flag is removed.
        return getDevice()
                .doesFileExist("/apex/com.android.uprobestats/etc/bpf/uprobestats/Binder.bpf");
    }

    private static final class ExpectedValues {
        final int intVal;
        final boolean boolVal;
        final long longVal;

        ExpectedValues(int intVal, boolean boolVal, long longVal) {
            this.intVal = intVal;
            this.boolVal = boolVal;
            this.longVal = longVal;
        }
    }
}
