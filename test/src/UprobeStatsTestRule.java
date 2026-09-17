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

import static com.google.common.truth.Truth.assertThat;

import android.cts.statsdatom.lib.AtomTestUtils;
import android.cts.statsdatom.lib.ConfigUtils;
import android.cts.statsdatom.lib.ReportUtils;

import com.android.internal.os.StatsdConfigProto;
import com.android.internal.os.StatsdConfigProto.Alert;
import com.android.internal.os.StatsdConfigProto.FieldMatcher;
import com.android.internal.os.StatsdConfigProto.StatsdConfig;
import com.android.internal.os.StatsdConfigProto.StatsdUprobeMetadata;
import com.android.internal.os.StatsdConfigProto.Subscription;
import com.android.internal.os.StatsdConfigProto.UprobestatsConfigLite;
import com.android.internal.os.StatsdConfigProto.UprobestatsDetails;
import com.android.internal.os.StatsdConfigProto.ValueMetric;
import com.android.os.AtomsProto.AppBreadcrumbReported;
import com.android.os.AtomsProto.Atom;
import com.android.os.StatsLog;
import com.android.os.framework.FrameworkExtensionAtoms;
import com.android.tradefed.device.DeviceNotAvailableException;
import com.android.tradefed.device.ITestDevice;
import com.android.tradefed.util.RunUtil;

import com.google.common.collect.ImmutableList;
import com.google.protobuf.Extension;
import com.google.protobuf.ExtensionRegistry;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.TextFormat;

import org.junit.rules.TestRule;
import org.junit.runner.Description;
import org.junit.runners.model.Statement;

import uprobestats.protos.Config.UprobestatsConfig;

import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class UprobeStatsTestRule implements TestRule {
    private Boolean mHas15ParamBindServiceLocked = null;
    private static final String CONFIG_DIR = "/data/misc/uprobestats-configs/";
    private static final String CONFIG_NAME = "config";
    private static final int APP_BREADCRUMB_REPORTED_MATCH_START_ID = 1;
    // Arbitrary unique identifiers for statsd configuration to avoid collisions.
    private static final int METRIC_ID = 8;
    private static final int ALERT_ID = 29754810;
    private static final int SUBSCRIPTION_ID = 29796753;

    private static final List<Integer> SELF_METRICS_ATOM_IDS =
            ImmutableList.of(
                    UprobestatsExtensionAtoms.UPROBE_STATS_INVOCATION_FIELD_NUMBER,
                    UprobestatsExtensionAtoms.UPROBE_STATS_INTERNAL_ERROR_FIELD_NUMBER,
                    UprobestatsExtensionAtoms.UPROBE_STATS_BPF_ATTACHED_FIELD_NUMBER,
                    UprobestatsExtensionAtoms.UPROBE_STATS_BPF_MAP_POLLED_FIELD_NUMBER);

    private Supplier<ITestDevice> mDeviceSupplier;
    private ExtensionRegistry mRegistry;
    private List<Atom> mReportedAtoms = new ArrayList<>();

    public UprobeStatsTestRule(Supplier<ITestDevice> deviceSupplier) {
        mDeviceSupplier = deviceSupplier;
    }

    public ExtensionRegistry getRegistry() {
        return mRegistry;
    }

    public ITestDevice getDevice() {
        return mDeviceSupplier.get();
    }

    @Override
    public Statement apply(Statement base, Description description) {
        return new Statement() {
            @Override
            public void evaluate() throws Throwable {
                initializeRegistry();
                initializeUprobeStats();
                base.evaluate();
            }
        };
    }

    /**
     * Starts UprobeStats with the given config and configures statsd to collect the given atomIds.
     */
    public void configureStatsDAndStartUprobeStats(
            Class clazz, String textprotoFilename, int... atomIds) throws Exception {
        // 1. Parse config from resources
        String textProto =
                new Scanner(clazz.getResourceAsStream("/" + textprotoFilename), "UTF-8")
                        .useDelimiter("\\A")
                        .next();
        UprobestatsConfig.Builder configBuilder = UprobestatsConfig.newBuilder();
        TextFormat.getParser().merge(textProto, configBuilder);
        UprobestatsConfig uprobeStatsConfig = configBuilder.build();
        UprobestatsConfigLite configLite = toUprobestatsConfigLite(uprobeStatsConfig, SUBSCRIPTION_ID);

        // 2. Configure StatsD
        StatsdConfig.Builder config =
                ConfigUtils.createConfigBuilder("com.android.uprobestats.test");
        for (int atomId : SELF_METRICS_ATOM_IDS) {
            ConfigUtils.addEventMetric(config, atomId);
        }
        for (int atomId : atomIds) {
            ConfigUtils.addEventMetric(config, atomId);
        }

        config.addSubscription(
                        Subscription.newBuilder()
                                .setId(SUBSCRIPTION_ID)
                                .setRuleType(Subscription.RuleType.ALERT)
                                .setRuleId(ALERT_ID)
                                .setUprobestatsDetails(
                                        UprobestatsDetails.newBuilder()
                                                .setConfig(configLite)))
                .addValueMetric(
                        ValueMetric.newBuilder()
                                .setId(METRIC_ID)
                                .setWhat(APP_BREADCRUMB_REPORTED_MATCH_START_ID)
                                .setBucket(StatsdConfigProto.TimeUnit.ONE_MINUTE)
                                // Get the label field's value:
                                .setValueField(
                                        FieldMatcher.newBuilder()
                                                .setField(Atom.APP_BREADCRUMB_REPORTED_FIELD_NUMBER)
                                                .addChild(
                                                        FieldMatcher.newBuilder()
                                                                .setField(
                                                                        AppBreadcrumbReported
                                                                                .LABEL_FIELD_NUMBER))))
                .addAtomMatcher(
                        StatsdConfigProto.AtomMatcher.newBuilder()
                                .setId(APP_BREADCRUMB_REPORTED_MATCH_START_ID)
                                .setSimpleAtomMatcher(
                                        StatsdConfigProto.SimpleAtomMatcher.newBuilder()
                                                .setAtomId(
                                                        Atom.APP_BREADCRUMB_REPORTED_FIELD_NUMBER)
                                                .addFieldValueMatcher(
                                                        ConfigUtils.createFvm(
                                                                        AppBreadcrumbReported
                                                                                .STATE_FIELD_NUMBER)
                                                                .setEqInt(
                                                                        AppBreadcrumbReported.State
                                                                                .START
                                                                                .getNumber()))))
                .addAlert(
                        Alert.newBuilder()
                                .setId(ALERT_ID)
                                .setMetricId(METRIC_ID)
                                .setNumBuckets(4)
                                .setRefractoryPeriodSecs(0)
                                .setTriggerIfSumGt(0))
                .addNoReportMetric(METRIC_ID);

        ConfigUtils.uploadConfig(getDevice(), config);

        // 3. Start UprobeStats by triggering the alert (with retry until daemon starts)
        for (int i = 0; i < 15; i++) {
            AtomTestUtils.sendAppBreadcrumbReportedAtom(getDevice());
            if (isUprobeStatsRunning()) {
                break;
            }
            Thread.sleep(1000);
        }
        waitForUprobeStats(30, TimeUnit.SECONDS);
    }

    /**
     * Starts UprobeStats with two concurrent tasks derived from the same configuration file
     * but assigned different Task IDs.
     *
     * <p>This is typically used to test scenarios where tasks might conflict over shared resources
     * (like BPF maps) defined in that single configuration.
     */
    public void configureStatsDAndStartConcurrentTasksFromSameConfig(
            Class clazz, String textprotoFilename, long taskId1, long taskId2, int... atomIds)
            throws Exception {
        configureStatsDAndStartMultipleConcurrentTasks(
                clazz,
                List.of(textprotoFilename, textprotoFilename),
                List.of(taskId1, taskId2),
                atomIds);
    }

    /**
     * Starts UprobeStats with two concurrent tasks derived from different configuration files
     * and assigned different Task IDs.
     *
     * <p>This is typically used to test baseline concurrency where tasks use independent resources.
     */
    public void configureStatsDAndStartConcurrentTasksFromDifferentConfigs(
            Class clazz,
            String textprotoFilename1,
            String textprotoFilename2,
            long taskId1,
            long taskId2,
            int... atomIds)
            throws Exception {
        configureStatsDAndStartMultipleConcurrentTasks(
                clazz,
                List.of(textprotoFilename1, textprotoFilename2),
                List.of(taskId1, taskId2),
                atomIds);
    }

    /**
     * Starts UprobeStats with multiple concurrent tasks derived from a list of configuration files
     * and assigned a corresponding list of Task IDs.
     */
    public void configureStatsDAndStartMultipleConcurrentTasks(
            Class clazz, List<String> textprotoFilenames, List<Long> taskIds, int... atomIds)
            throws Exception {
        int numConfigs = textprotoFilenames.size();
        if (numConfigs != taskIds.size()) {
            throw new IllegalArgumentException("Number of configs and task IDs must match");
        }

        List<UprobestatsConfig> configs = new ArrayList<>();
        for (int i = 0; i < numConfigs; i++) {
            String textProto =
                    new Scanner(clazz.getResourceAsStream("/" + textprotoFilenames.get(i)), "UTF-8")
                            .useDelimiter("\\A")
                            .next();
            UprobestatsConfig.Builder configBuilder = UprobestatsConfig.newBuilder();
            TextFormat.getParser().merge(textProto, configBuilder);
            configBuilder.getTasksBuilder(0).setTaskId(taskIds.get(i));
            configBuilder.getTasksBuilder(0).setDurationSeconds(60);
            configs.add(configBuilder.build());
        }

        // Configure StatsD
        StatsdConfig.Builder config =
                ConfigUtils.createConfigBuilder("com.android.uprobestats.test");
        for (int atomId : SELF_METRICS_ATOM_IDS) {
            ConfigUtils.addEventMetric(config, atomId);
        }
        for (int atomId : atomIds) {
            ConfigUtils.addEventMetric(config, atomId);
        }

        // Base IDs for statsd configuration. These are arbitrary unique identifiers
        // incremented per config to avoid collisions in concurrent tests.
        int baseMatcherId = 1;
        int baseMetricId = 8;
        int baseAlertId = 29754810;
        int baseSubscriptionId = 29796753;
        int baseLabel = 1;

        for (int i = 0; i < numConfigs; i++) {
            int matcherId = baseMatcherId + i;
            int metricId = baseMetricId + i;
            int alertId = baseAlertId + i;
            int subscriptionId = baseSubscriptionId + i;
            int label = baseLabel + i;

            // Matcher
            config.addAtomMatcher(
                    StatsdConfigProto.AtomMatcher.newBuilder()
                            .setId(matcherId)
                            .setSimpleAtomMatcher(
                                    StatsdConfigProto.SimpleAtomMatcher.newBuilder()
                                            .setAtomId(Atom.APP_BREADCRUMB_REPORTED_FIELD_NUMBER)
                                            .addFieldValueMatcher(
                                                    ConfigUtils.createFvm(
                                                                    AppBreadcrumbReported
                                                                            .STATE_FIELD_NUMBER)
                                                            .setEqInt(
                                                                    AppBreadcrumbReported.State
                                                                            .START
                                                                            .getNumber()))
                                            .addFieldValueMatcher(
                                                    ConfigUtils.createFvm(
                                                                    AppBreadcrumbReported
                                                                            .LABEL_FIELD_NUMBER)
                                                            .setEqInt(label))));

            // Metric
            config.addValueMetric(
                    ValueMetric.newBuilder()
                            .setId(metricId)
                            .setWhat(matcherId)
                            .setBucket(StatsdConfigProto.TimeUnit.ONE_MINUTE)
                            .setValueField(
                                    FieldMatcher.newBuilder()
                                            .setField(Atom.APP_BREADCRUMB_REPORTED_FIELD_NUMBER)
                                            .addChild(
                                                    FieldMatcher.newBuilder()
                                                            .setField(
                                                                    AppBreadcrumbReported
                                                                            .LABEL_FIELD_NUMBER))));

            // Alert
            config.addAlert(
                    Alert.newBuilder()
                            .setId(alertId)
                            .setMetricId(metricId)
                            .setNumBuckets(4)
                            .setRefractoryPeriodSecs(0)
                            .setTriggerIfSumGt(0));

            // Subscription
            config.addSubscription(
                    Subscription.newBuilder()
                            .setId(subscriptionId)
                            .setRuleType(Subscription.RuleType.ALERT)
                            .setRuleId(alertId)
                            .setUprobestatsDetails(
                                    UprobestatsDetails.newBuilder()
                                            .setConfig(
                                                    toUprobestatsConfigLite(
                                                            configs.get(i), subscriptionId))));

            config.addNoReportMetric(metricId);
        }

        ConfigUtils.uploadConfig(getDevice(), config);

        // Start UprobeStats by triggering all alerts
        for (int i = 0; i < numConfigs; i++) {
            int label = baseLabel + i;
            AtomTestUtils.sendAppBreadcrumbReportedAtom(
                    getDevice(), AppBreadcrumbReported.State.START.getNumber(), label);
        }

        waitForUprobeStats(30, TimeUnit.SECONDS);
    }

    /**
     * Waits for an extension atom that matches the given predicate to be reported to statsd within
     * 30 seconds.
     */
    public <T> T waitForExtensionAtom(
            Extension<Atom, T> extension, java.util.function.Predicate<T> predicate)
            throws Exception {
        return waitForExtensionAtom(extension, predicate, 30, TimeUnit.SECONDS);
    }

    /** Waits for an extension atom that matches the given predicate to be reported to statsd. */
    public <T> T waitForExtensionAtom(
            Extension<Atom, T> extension,
            java.util.function.Predicate<T> predicate,
            long timeout,
            TimeUnit unit)
            throws Exception {
        waitForState(
                () -> getExtensionAtoms(extension).anyMatch(predicate),
                "extension atoms",
                timeout,
                unit);

        return getExtensionAtoms(extension).filter(predicate).findFirst().get();
    }

    /** Waits for the given BPF program to be attached by UprobeStats within 30 seconds. */
    public void waitForBpfAttachment(UprobeStatsBpfProgram bpfProgram) throws Exception {
        waitForBpfAttachment(bpfProgram, 30, TimeUnit.SECONDS);
    }

    /** Waits for the given BPF program to be attached by UprobeStats. */
    public void waitForBpfAttachment(UprobeStatsBpfProgram bpfProgram, long timeout, TimeUnit unit)
            throws Exception {
        waitForExtensionAtom(
                UprobestatsExtensionAtoms.uprobeStatsBpfAttached,
                atom -> atom.getBpfProgram() == bpfProgram,
                timeout,
                unit);
    }

    /**
     * Asserts that the given BPF program and map path have been executed and polled by UprobeStats,
     * as evidenced by the presence of the corresponding self-metrics atoms.
     */
    public void assertSelfMetricsReported(
            UprobeStatsBpfProgram bpfProgram, UprobeStatsBpfMapPath bpfMapPath) throws Exception {
        assertSelfMetricsReported(
                bpfProgram, bpfMapPath, atom -> assertThat(atom.getEventsCount()).isGreaterThan(0));
    }

    /**
     * Asserts that the given BPF program and map path have been executed and polled by UprobeStats,
     * as evidenced by the presence of the corresponding self-metrics atoms. Optionally asserts that
     * the BPF map polled atom passes the given predicate.
     */
    public void assertSelfMetricsReported(
            UprobeStatsBpfProgram bpfProgram,
            UprobeStatsBpfMapPath bpfMapPath,
            Consumer<UprobeStatsBpfMapPolled> bpfMapPolledConsumer)
            throws Exception {

        waitForExtensionAtom(UprobestatsExtensionAtoms.uprobeStatsInvocation, atom -> true);

        // Many tests already do this. Do it here anyway just in case they don't.
        waitForBpfAttachment(bpfProgram);

        // Wait for the probe to finish so that the BpfMapPolled atom is there
        waitForExtensionAtom(
                UprobestatsExtensionAtoms.uprobeStatsBpfMapPolled,
                atom -> atom.getMapPath() == bpfMapPath);

        // More detailed assertions against BpfMapPolled
        long countBpfMapPolled =
                getExtensionAtoms(UprobestatsExtensionAtoms.uprobeStatsBpfMapPolled)
                        .filter(atom -> atom.getMapPath() == bpfMapPath)
                        .count();
        assertThat(countBpfMapPolled).isEqualTo(1);

        UprobeStatsBpfMapPolled expectedEvent =
                getExtensionAtoms(UprobestatsExtensionAtoms.uprobeStatsBpfMapPolled)
                        .filter(atom -> atom.getMapPath() == bpfMapPath)
                        .findFirst()
                        .get();
        // TODO(b/554401018): Revisit and replace this lenient check with a strict check once we
        // can detect the StatsD APEX version or capability on device. On older platform / StatsD
        // versions, statsd_metadata is not injected so task_id defaults to 0, whereas on updated
        // StatsD (git_main+), task_id equals SUBSCRIPTION_ID.
        assertThat(expectedEvent.getTaskId()).isIn(List.of(0L, (long) SUBSCRIPTION_ID));
        bpfMapPolledConsumer.accept(expectedEvent);
    }

    /**
     * Returns a stream of atoms that have the given extension. This method will also query statsd
     * for any new atoms that have been reported since the last time this method was called.
     */
    public <T> Stream<T> getExtensionAtoms(Extension<Atom, T> extension) throws Exception {
        mReportedAtoms.addAll(getReportedAtomsAndDeleteReport());
        return mReportedAtoms.stream()
                .filter(atom -> atom.hasExtension(extension))
                .map(atom -> atom.getExtension(extension));
    }

    /** Waits for the uprobestats process to start */
    public void waitForUprobeStats(long timeout, TimeUnit unit)
            throws TimeoutException, DeviceNotAvailableException {
        waitForState(this::isUprobeStatsRunning, "uprobestats to start", timeout, unit);
    }

    public boolean isProcessRunning(String processName) throws DeviceNotAvailableException {
        String pid = getDevice().executeShellCommand("pidof " + processName);
        return pid != null && !pid.isEmpty() && pid.matches("[\\d\\s]+");
    }

    public boolean isUprobeStatsRunning() throws DeviceNotAvailableException {
        return isProcessRunning("uprobestats");
    }

    /** Waits for the given process to start */
    public void waitForProcess(String processName, long timeout, TimeUnit unit)
            throws TimeoutException, DeviceNotAvailableException {
        waitForState(
                () -> isProcessRunning(processName),
                "process '" + processName + "' to start",
                timeout,
                unit);
    }

    /** Waits for the uprobestats process to exit */
    public void waitForUprobeStatsExit(long timeout, TimeUnit unit)
            throws TimeoutException, DeviceNotAvailableException {
        waitForState(() -> !isUprobeStatsRunning(), "uprobestats to exit", timeout, unit);
    }

    public void waitForProcessExit(String processName, long timeout, TimeUnit unit)
            throws TimeoutException, DeviceNotAvailableException {
        waitForState(
                () -> !isProcessRunning(processName),
                "process '" + processName + "' to exit",
                timeout,
                unit);
    }

    /** Waits for a certain condition to become true. */
    public void waitForCondition(Supplier<Boolean> condition, long timeout, TimeUnit unit)
            throws TimeoutException {
        long startTime = System.currentTimeMillis();
        long timeoutMillis = unit.toMillis(timeout);

        while (true) {
            // Calculate remaining time
            long elapsedTime = System.currentTimeMillis() - startTime;
            long remainingTime = timeoutMillis - elapsedTime;

            if (remainingTime <= 0) {
                throw new TimeoutException();
            }

            if (condition.get()) {
                break;
            }

            RunUtil.getDefault().sleep(AtomTestUtils.WAIT_TIME_SHORT);
        }
    }

    /**
     * Returns all the atoms reported to statsd in the test. Note the footgun in
     * `ReportUtils.getEventMetricDataList`. Once you call it, the report is deleted.
     */
    private List<Atom> getReportedAtomsAndDeleteReport() throws Exception {
        return ReportUtils.getEventMetricDataList(mDeviceSupplier.get(), mRegistry).stream()
                .map(StatsLog.EventMetricData::getAtom)
                .collect(Collectors.toList());
    }

    /** Initializes and then sets up the statsd extension registry */
    private void initializeRegistry() throws Exception {
        ConfigUtils.removeConfig(getDevice());
        ReportUtils.clearReports(getDevice());
        mReportedAtoms.clear();
        ExtensionRegistry registry = ExtensionRegistry.newInstance();
        UprobestatsExtensionAtoms.registerAllExtensions(registry);
        FrameworkExtensionAtoms.registerAllExtensions(registry);
        mRegistry = registry;
    }

    /**
     * Initializes UprobeStats by deleting the config file and waiting for any existing process to
     * exit.
     */
    private void initializeUprobeStats() throws Exception {
        getDevice().deleteFile(CONFIG_DIR + CONFIG_NAME);
        waitForUprobeStatsExit(60, TimeUnit.SECONDS);
    }

    private void waitForState(
            Callable<Boolean> condition,
            String description,
            long timeout,
            TimeUnit unit)
            throws TimeoutException, DeviceNotAvailableException {
        waitForCondition(
                () -> {
                    try {
                        return condition.call();
                    } catch (DeviceNotAvailableException e) {
                        throw new RuntimeException(
                                "Device became unavailable while waiting for " + description, e);
                    } catch (Exception e) {
                        throw new RuntimeException("Failed while waiting for " + description, e);
                    }
                },
                timeout,
                unit);
    }

    public boolean isLibbpfEnabled() throws Exception {
        // We use the presence of Binder.bpf as a proxy to determine if the device
        // was built with RELEASE_UPROBESTATS_LIBBPF=true. This is a temporary
        // workaround until all BPFs are migrated and the flag is removed.
        return getDevice()
                .doesFileExist("/apex/com.android.uprobestats/etc/bpf/uprobestats/Binder.bpf");
    }

    public static final String DISRUPTIVE_APP_CONFIG = "disruptive_app.textproto";
    public static final String DISRUPTIVE_APP_CONFIG_V37 = "disruptive_app_v37.textproto";



    /**
     * Returns the appropriate disruptive_app textproto configuration filename based on whether
     * system_server supports the 15-parameter or 13-parameter bindServiceLocked method.
     */
    public String getDisruptiveAppConfig() throws Exception {
        return has15ParamBindServiceLocked()
                ? DISRUPTIVE_APP_CONFIG
                : DISRUPTIVE_APP_CONFIG_V37;
    }

    /**
     * Probes whether ActiveServices.bindServiceLocked has 15 parameters on the device under test.
     *
     * <p>UprobeStatsTestApk cannot link against platform hidden APIs (platform_apis: false is
     * required for MTS tests). Instead, we broadcast to DisruptiveTestApp (which has
     * platform_apis: true and holds the DYNAMIC_INSTRUMENTATION permission) to query
     * DynamicInstrumentationManager directly over Binder to determine the signature in
     * system_server.
     */
    public boolean has15ParamBindServiceLocked() throws Exception {
        if (mHas15ParamBindServiceLocked != null) {
            return mHas15ParamBindServiceLocked;
        }
        String output = getDevice().executeShellCommand(
                "am broadcast -a com.android.uprobestats.disruptive.CHECK_BIND_SERVICE "
                + "-n com.android.uprobestats.disruptive/.MethodSignatureReceiver");
        mHas15ParamBindServiceLocked = output != null && output.contains("result=1");
        return mHas15ParamBindServiceLocked;
    }

    private static UprobestatsConfigLite toUprobestatsConfigLite(
            UprobestatsConfig config, long subscriptionId) {
        try {
            return UprobestatsConfigLite.parseFrom(config.toByteString()).toBuilder()
                    .setStatsdMetadata(
                            StatsdUprobeMetadata.newBuilder().setSubscriptionId(subscriptionId))
                    .build();
        } catch (InvalidProtocolBufferException e) {
            throw new RuntimeException("Failed to parse UprobestatsConfigLite", e);
        }
    }
}
