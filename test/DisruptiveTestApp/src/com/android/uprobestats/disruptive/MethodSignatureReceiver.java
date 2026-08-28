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

package com.android.uprobestats.disruptive;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.IBinder;
import android.os.ServiceManager;
import android.os.instrumentation.ExecutableMethodFileOffsets;
import android.os.instrumentation.IDynamicInstrumentationManager;
import android.os.instrumentation.IOffsetCallback;
import android.os.instrumentation.MethodDescriptor;
import android.os.instrumentation.TargetProcess;
import android.util.Log;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * BroadcastReceiver that directly queries {@link IDynamicInstrumentationManager} to determine
 * whether {@code ActiveServices.bindServiceLocked} on the current device has 15 parameters
 * (with callingUid and callingPid) or 13 parameters.
 */
public class MethodSignatureReceiver extends BroadcastReceiver {
    private static final String TAG = "MethodSignatureReceiver";
    public static final String ACTION_CHECK_BIND_SERVICE =
            "com.android.uprobestats.disruptive.CHECK_BIND_SERVICE";

    private static final String[] PARAMS_15 = new String[] {
        "android.app.IApplicationThread",
        "android.os.IBinder",
        "android.content.Intent",
        "java.lang.String",
        "android.app.IServiceConnection",
        "long",
        "java.lang.String",
        "boolean",
        "int",
        "java.lang.String",
        "android.app.IApplicationThread",
        "java.lang.String",
        "int",
        "int",
        "int"
    };

    @Override
    public void onReceive(Context context, Intent intent) {
        if (!ACTION_CHECK_BIND_SERVICE.equals(intent.getAction())) {
            return;
        }
        final PendingResult pendingResult = goAsync();
        new Thread(() -> {
            boolean has15 = check15ParamBindService();
            pendingResult.setResultCode(has15 ? 1 : 0);
            pendingResult.finish();
        }).start();
    }

    private boolean check15ParamBindService() {
        IBinder binder = ServiceManager.getService("dynamic_instrumentation");
        if (binder == null) {
            Log.w(TAG, "dynamic_instrumentation service is null");
            return false;
        }
        IDynamicInstrumentationManager manager =
                IDynamicInstrumentationManager.Stub.asInterface(binder);
        if (manager == null) {
            Log.w(TAG, "IDynamicInstrumentationManager is null");
            return false;
        }

        TargetProcess targetProcess = new TargetProcess();
        targetProcess.processName = "system_server";

        MethodDescriptor methodDescriptor = new MethodDescriptor();
        methodDescriptor.fullyQualifiedClassName = "com.android.server.am.ActiveServices";
        methodDescriptor.methodName = "bindServiceLocked";
        methodDescriptor.fullyQualifiedParameters = PARAMS_15;

        CompletableFuture<Boolean> future = new CompletableFuture<>();
        try {
            manager.getExecutableMethodFileOffsets(
                    targetProcess,
                    methodDescriptor,
                    new IOffsetCallback.Stub() {
                        @Override
                        public void onResult(ExecutableMethodFileOffsets offsets) {
                            future.complete(true);
                        }
                    });
            return future.get(3, TimeUnit.SECONDS);
        } catch (Exception e) {
            Log.i(TAG, "15-param bindServiceLocked check failed: " + e.getMessage());
            return false;
        }
    }
}
