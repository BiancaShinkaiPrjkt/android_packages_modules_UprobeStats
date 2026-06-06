/*
 * Copyright (C) 2024 The Android Open Source Project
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

import android.cts.statsdatom.lib.AtomTestUtils;
import android.platform.test.annotations.RequiresFlagsEnabled;
import android.platform.test.flag.junit.CheckFlagsRule;
import android.platform.test.flag.junit.host.HostFlagsValueProvider;

import com.android.compatibility.common.util.CpuFeatures;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import com.android.tradefed.testtype.junit4.BaseHostJUnit4Test;
import com.android.tradefed.util.RunUtil;

import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * Tests that UprobeStats can instrument both AOT and JIT compiled java code via integration with
 * ART. This test is currently only run on userdebug devices, as it relies on code that is only
 * included in userdebug builds, as we conditionally include code that is exclusively used for this
 * test.
 */
@RunWith(DeviceJUnit4ClassRunner.class)
public class ArtTest extends BaseHostJUnit4Test {
    private static final String JIT_CONFIG = "atms_startActivityAsUser.textproto";
    private static final String AOT_CONFIG = "ams_updateDeviceIdletempAllowlist.textproto";

    @Rule(order = 0)
    public final CheckFlagsRule mCheckFlagsRule =
            HostFlagsValueProvider.createCheckFlagsRule(this::getDevice);

    @Rule(order = 1)
    public final UprobeStatsTestRule mUprobeStatsTestRule =
            new UprobeStatsTestRule(this::getDevice);

    // hash of the string "com.android.uprobestats.disruptive", which gets sent as a long to statsd
    static long COM_ANDROID_UPROBESTATS_DISRUPTIVE_PACKAGE_NAME_HASH = -576996686495794312L;

    @Test
    @RequiresFlagsEnabled({
        com.android.art.rw.flags.Flags.FLAG_DYNAMIC_INSTRUMENTATION_METHOD_ENTRY_HOOK,
    })
    public void fetchValuesFromRegistersAndStack_jit() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()));

        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                JIT_CONFIG,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(com.android.uprobestats.UprobeStatsBpfProgram.UPROBE_STATS_BPF_PROGRAM_UNSPECIFIED);

        // Should trigger ActivityTaskManagerService#startActivityAsUser
        getDevice()
                .executeShellCommand(
                        "am start -n" + " com.android.uprobestats.disruptive/.TestActivity");

        // See if the atom made it
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                reported -> reported.getFirstField() == 1
                        && reported.getSecondField() == -2
                        && reported.getThirdField() == COM_ANDROID_UPROBESTATS_DISRUPTIVE_PACKAGE_NAME_HASH
        );
    }

    // hash of the string "shell", which gets sent as a long to statsd
    static long SHELL_HASH = -5667491721050574174L;
    static int REASON_CODE = 316;

    @Test
    public void fetchValuesFromRegistersAndStack_aot() throws Exception {
        assumeTrue(CpuFeatures.isArm64(getDevice()) || isLibbpfEnabled());
        mUprobeStatsTestRule.configureStatsDAndStartUprobeStats(
                getClass(),
                AOT_CONFIG,
                UprobestatsExtensionAtoms.TEST_UPROBESTATS_ATOM_REPORTED_FIELD_NUMBER);

        mUprobeStatsTestRule.waitForBpfAttachment(com.android.uprobestats.UprobeStatsBpfProgram.UPROBE_STATS_BPF_PROGRAM_UNSPECIFIED);

        // Set tempallowlist
        getDevice().executeShellCommand("cmd deviceidle tempwhitelist com.android.shell");

        // See if the atom made it
        mUprobeStatsTestRule.waitForExtensionAtom(
                UprobestatsExtensionAtoms.testUprobestatsAtomReported,
                match -> match.getFirstField() == 1
                        && match.getSecondField() == REASON_CODE
                        && match.getThirdField() == SHELL_HASH
        );
    }

    private boolean isLibbpfEnabled() throws Exception {
        // We use the presence of Binder.bpf as a proxy to determine if the device
        // was built with RELEASE_UPROBESTATS_LIBBPF=true. This is a temporary
        // workaround until all BPFs are migrated and the flag is removed.
        return getDevice()
                .doesFileExist("/apex/com.android.uprobestats/etc/bpf/uprobestats/ArtTest.bpf");
    }

    // TODO: b/445930395 - add tests for static methods and floating point arguments
}
