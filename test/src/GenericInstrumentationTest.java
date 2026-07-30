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
import static com.android.uprobestats.flags.Flags.FLAG_GENERIC_INSTRUMENTATION;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.Assume.assumeTrue;

import android.cts.statsdatom.lib.DeviceUtils;
import android.platform.test.annotations.RequiresFlagsEnabled;
import android.platform.test.flag.junit.CheckFlagsRule;
import android.platform.test.flag.junit.host.HostFlagsValueProvider;

import com.android.compatibility.common.util.CpuFeatures;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import com.android.tradefed.testtype.junit4.BaseHostJUnit4Test;
import com.android.tradefed.util.RunUtil;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestName;
import org.junit.runner.RunWith;

import com.android.os.AtomsProto.Atom;

import com.google.protobuf.Extension;

import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

@RunWith(DeviceJUnit4ClassRunner.class)
public class GenericInstrumentationTest extends BaseHostJUnit4Test {

    private static final int CINNAMON_BUN = 37; // android.os.Build.VERSION_CODES.CINNAMON_BUN

    private static final String BINDER_TRANSACTION_CONFIG = "binder.textproto";
    private static final String RESOLVE_PROCESS_FRAMEWORK_CONFIG =
            "resolve_process_framework.textproto";
    private static final String RESOLVE_PROCESS_CUSTOM_CONFIG = "resolve_process_custom.textproto";
    private static final String GENERIC_INSTRUMENTATION_PRIMITIVE_ARGS_CONFIG =
            "generic_instrumentation_primitive_args.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_STATIC_METHOD_CONFIG =
            "generic_instrumentation_v2_static_method.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_PRIMITIVE_ARGS_CONFIG =
            "generic_instrumentation_v2_primitive_args.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_STRINGS_CONFIG =
            "generic_instrumentation_v2_strings.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_ARRAYS_CONFIG =
            "generic_instrumentation_v2_arrays.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_STACK_ARGS_CONFIG =
            "generic_instrumentation_v2_stack_args.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_STACK_ARRAY_CONFIG =
            "generic_instrumentation_v2_stack_array.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_ATMS_CONFIG =
            "generic_instrumentation_v2_atms.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_MULTI_PROBE_CONFIG =
            "generic_instrumentation_v2_multi_probe.textproto";
    private static final String GENERIC_INSTRUMENTATION_V2_AIDL_CALLING_UID_SUCCESS_CONFIG =
            "generic_instrumentation_v2_aidl_calling_uid_success.textproto";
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
    private static final String ACTION_TRIGGER_KILL_BACKGROUND_PROCESSES =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_KILL_BACKGROUND_PROCESSES";
    private static final String ACTION_TRIGGER_CUSTOM = TEST_APK_PACKAGE_NAME + ".TRIGGER_CUSTOM";
    private static final String ACTION_TRIGGER_STATIC_METHOD =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_STATIC_METHOD";
    private static final String ACTION_TRIGGER_STATIC_METHOD_JIT =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_STATIC_METHOD_JIT";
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
    private static final String ACTION_TRIGGER_STACK_SPILLED =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_STACK_SPILLED";
    private static final String ACTION_TRIGGER_STACK_SPILLED_ARRAY =
            TEST_APK_PACKAGE_NAME + ".TRIGGER_STACK_SPILLED_ARRAY";
    private static final String EXTRA_INT_VAL = "intVal";
    private static final String EXTRA_BOOL_VAL = "boolVal";
    private static final String EXTRA_LONG_VAL = "longVal";
    private static final String EXTRA_STRING_VAL = "stringVal";
    private static final String EXTRA_ARRAY_VAL = "arrayVal";

    @Rule(order = 0)
    public final CheckFlagsRule mCheckFlagsRule =
            HostFlagsValueProvider.createCheckFlagsRule(this::getDevice);

    @Rule(order = 1)
    public final UprobeStatsTestRule mUprobeStatsTestRule =
            new UprobeStatsTestRule(this::getDevice);

    @Rule(order = 2)
    public final TestName mTestName = new TestName();

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_staticMethod_aot() throws Exception {
        runV2StaticMethodTest(/* aot= */ true);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_staticMethod_jit() throws Exception {
        runV2StaticMethodTest(/* aot= */ false);
    }

    private void runV2StaticMethodTest(boolean aot) throws Exception {
        runV2Test(
                aot,
                GENERIC_INSTRUMENTATION_V2_STATIC_METHOD_CONFIG,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                ACTION_TRIGGER_STATIC_METHOD,
                "--ei intVal 789 --ez boolVal true --el longVal 987654",
                atom ->
                        atom.getFirstField() == 1L
                                && atom.getSecondField() == 789L
                                && atom.getThirdField() == 987654L);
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
    public void apkProcess_genericInstrumentation_v2_primitiveArgs_aot() throws Exception {
        runV2PrimitiveArgsTest(/* aot= */ true);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_primitiveArgs_jit() throws Exception {
        runV2PrimitiveArgsTest(/* aot= */ false);
    }

    private void prepareCompilationMode(boolean aot) throws Exception {
        if (aot) {
            assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
            getDevice().executeShellCommand("pm compile -m speed -f " + TEST_APK_PACKAGE_NAME);
        } else {
            assumeTrue(CpuFeatures.isArm64(getDevice()));
            getDevice().executeShellCommand("pm compile --reset " + TEST_APK_PACKAGE_NAME);
        }
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);
    }

    private <T> void runV2Test(
            boolean aot,
            String configProto,
            int atomFieldNumber,
            Extension<Atom, T> extension,
            String action,
            String intentExtras,
            Predicate<T> atomMatcher)
            throws Exception {
        prepareCompilationMode(aot);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(), TEST_APK_PACKAGE_NAME, TEST_APK_ACTIVITY_NAME, null, null)) {

            mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                    getClass(), configProto, atomFieldNumber);

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL);

            String command =
                    "am start -n "
                            + TEST_APK_COMPONENT_NAME
                            + " -e action "
                            + action
                            + " "
                            + intentExtras;
            getDevice().executeShellCommand(command);

            mUprobeStatsTestRule.waitForExtensionAtom(extension, atomMatcher);

            mUprobeStatsTestRule.assertSelfMetricsReported(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL,
                    UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_V2_CALL_DETAIL_BUF,
                    atom -> assertThat(atom.getEventsCount()).isEqualTo(1L));
        }
    }

    private void runV2PrimitiveArgsTest(boolean aot) throws Exception {
        runV2Test(
                aot,
                GENERIC_INSTRUMENTATION_V2_PRIMITIVE_ARGS_CONFIG,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                ACTION_TRIGGER_PRIMITIVES,
                "--ei intVal 123 --ez boolVal true --el longVal 456",
                atom ->
                        atom.getFirstField() == 1L
                                && atom.getSecondField() == 123L
                                && atom.getThirdField() == 456L);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_multiProbe_aot() throws Exception {
        runV2MultiProbeTest(/* aot= */ true);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_multiProbe_jit() throws Exception {
        runV2MultiProbeTest(/* aot= */ false);
    }

    private void runV2MultiProbeTest(boolean aot) throws Exception {
        prepareCompilationMode(aot);

        try (AutoCloseable a =
                DeviceUtils.withActivity(
                        getDevice(), TEST_APK_PACKAGE_NAME, TEST_APK_ACTIVITY_NAME, null, null)) {

            mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                    getClass(),
                    GENERIC_INSTRUMENTATION_V2_MULTI_PROBE_CONFIG,
                    UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER,
                    UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER);

            mUprobeStatsTestRule.waitForBpfAttachment(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL);

            String cmdPrimitive =
                    "am start -n "
                            + TEST_APK_COMPONENT_NAME
                            + " -e action "
                            + ACTION_TRIGGER_PRIMITIVES
                            + " --ei intVal 123 --ez boolVal true --el longVal 456";
            getDevice().executeShellCommand(cmdPrimitive);

            String cmdString =
                    "am start -n "
                            + TEST_APK_COMPONENT_NAME
                            + " -e action "
                            + ACTION_TRIGGER_STRINGS
                            + " -e stringVal hello_multi_probe";
            getDevice().executeShellCommand(cmdString);

            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                    atom ->
                            atom.getFirstField() == 1L
                                    && atom.getSecondField() == 123L
                                    && atom.getThirdField() == 456L);

            mUprobeStatsTestRule.waitForExtensionAtom(
                    UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                    atom -> atom.getPackageName().equals("hello_multi_probe"));

            mUprobeStatsTestRule.assertSelfMetricsReported(
                    UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL,
                    UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_V2_CALL_DETAIL_BUF,
                    atom -> assertThat(atom.getEventsCount()).isEqualTo(2L));
        }
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_strings_aot() throws Exception {
        runStringsTest(/* aot= */ true);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_strings_jit() throws Exception {
        runStringsTest(/* aot= */ false);
    }

    private void runStringsTest(boolean aot) throws Exception {
        runV2Test(
                aot,
                GENERIC_INSTRUMENTATION_V2_STRINGS_CONFIG,
                UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                ACTION_TRIGGER_STRINGS,
                "-e stringVal hello_uprobestats",
                atom -> atom.getPackageName().equals("hello_uprobestats"));
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_arrays_aot() throws Exception {
        runArraysTest(/* aot= */ true);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_arrays_jit() throws Exception {
        runArraysTest(/* aot= */ false);
    }

    private void runArraysTest(boolean aot) throws Exception {
        runV2Test(
                aot,
                GENERIC_INSTRUMENTATION_V2_ARRAYS_CONFIG,
                UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                ACTION_TRIGGER_ARRAYS,
                "-e arrayVal 41424344",
                atom -> atom.getPackageName().equals("ABCD"));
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

            // 4. Synchronously wait & assert that all 4 unique parameter-isolated
            // execution atoms are reported.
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

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_stackSpilledArgs_aot() throws Exception {
        runStackSpilledArgsTest(/* aot= */ true);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_stackSpilledArgs_jit() throws Exception {
        runStackSpilledArgsTest(/* aot= */ false);
    }

    private void runStackSpilledArgsTest(boolean aot) throws Exception {
        runV2Test(
                aot,
                GENERIC_INSTRUMENTATION_V2_STACK_ARGS_CONFIG,
                UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                ACTION_TRIGGER_STACK_SPILLED,
                "--ei intVal 999 -e stringVal stack_hello",
                atom ->
                        atom.getPackageName().equals("stack_hello")
                                && atom.getNewState() == 999);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_stackSpilledArray_aot() throws Exception {
        runStackSpilledArrayTest(/* aot= */ true);
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void apkProcess_genericInstrumentation_v2_stackSpilledArray_jit() throws Exception {
        runStackSpilledArrayTest(/* aot= */ false);
    }

    private void runStackSpilledArrayTest(boolean aot) throws Exception {
        runV2Test(
                aot,
                GENERIC_INSTRUMENTATION_V2_STACK_ARRAY_CONFIG,
                UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER,
                UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                ACTION_TRIGGER_STACK_SPILLED_ARRAY,
                "-e arrayVal 58595A5B",
                atom -> atom.getPackageName().equals("XYZ["));
    }

    @Test
    @RequiresFlagsEnabled(FLAG_GENERIC_INSTRUMENTATION)
    public void framework_genericInstrumentation_v2_startActivityAsUser_jit() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));
        assumeTrue(getDevice().getApiLevel() >= CINNAMON_BUN);

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                GENERIC_INSTRUMENTATION_V2_ATMS_CONFIG,
                UprobestatsExtensionAtoms.SET_COMPONENT_ENABLED_SETTING_REPORTED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL);

        getDevice().executeShellCommand(
                "am start -n com.android.uprobestats.disruptive/.TestActivity");

        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.setComponentEnabledSettingReported,
                atom ->
                        atom.getPackageName().equals("com.android.shell")
                                || atom.getPackageName().equals("com.android.commands.am"));

        mUprobeStatsTestRule.assertSelfMetricsReported(
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL,
                UprobeStatsBpfMapPath.BPF_MAP_PATH_GENERIC_INSTRUMENTATION_V2_CALL_DETAIL_BUF,
                atom -> assertThat(atom.getEventsCount()).isGreaterThan(0L));
    }

    @Test
    @RequiresFlagsEnabled({FLAG_ENABLE_BINDER_TRANSACTION, FLAG_GENERIC_INSTRUMENTATION})
    public void binderTransaction_aidlCallingUid_success() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                GENERIC_INSTRUMENTATION_V2_AIDL_CALLING_UID_SUCCESS_CONFIG,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(
                UprobeStatsBpfProgram.PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL);

        // Should trigger killBackgroundProcesses over Binder IPC
        String command =
                "am start -n "
                        + TEST_APK_COMPONENT_NAME
                        + " -e action "
                        + ACTION_TRIGGER_KILL_BACKGROUND_PROCESSES;
        getDevice().executeShellCommand(command);

        // Verify we received the target method atom with calling UID in field 1 and userId in field 2
        final int testAppUid = DeviceUtils.getAppUid(getDevice(), TEST_APK_PACKAGE_NAME);
        TestUprobeStatsAtomReported reported =
                mUprobeStatsTestRule.waitForExtensionAtom(
                        UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                        atom -> atom.hasFirstField() && atom.getFirstField() == testAppUid);

        assertThat(reported).isNotNull();
        assertThat(reported.hasFirstField()).isTrue();
        assertThat(reported.getFirstField()).isEqualTo(testAppUid);
        assertThat(reported.hasSecondField()).isTrue();
        assertThat(reported.getSecondField()).isEqualTo(0); // userId
    }

    private boolean isLibbpfEnabled() throws Exception {
        return mUprobeStatsTestRule.isLibbpfEnabled();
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
