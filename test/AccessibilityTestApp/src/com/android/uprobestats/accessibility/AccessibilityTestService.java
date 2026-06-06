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

package com.android.uprobestats.accessibility;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.view.accessibility.AccessibilityEvent;
import android.util.Log;

public class AccessibilityTestService extends AccessibilityService {
    private static final String TAG = "AccessibilityTestService";
    private static final String TRIGGER_ACTION = "com.android.uprobestats.accessibility.TRIGGER_ACTION";
    private static final String ACTION_TAKE_SCREENSHOT =
            "com.android.uprobestats.accessibility.TAKE_SCREENSHOT";
    private static final String ACTION_TAKE_SCREENSHOT_OF_WINDOW =
            "com.android.uprobestats.accessibility.TAKE_SCREENSHOT_OF_WINDOW";
    private static final String ACTION_GLOBAL_ACTION_TAKE_SCREENSHOT =
            "com.android.uprobestats.accessibility.GLOBAL_ACTION_TAKE_SCREENSHOT";

    private final BroadcastReceiver mReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            if (TRIGGER_ACTION.equals(action)) {
                Log.d(TAG, "Triggering action: getRootInActiveWindow");
                // This should trigger a transaction on IAccessibilityServiceConnection
                getRootInActiveWindow();
            } else if (ACTION_TAKE_SCREENSHOT.equals(action)) {
                Log.d(TAG, "Triggering action: takeScreenshot");
                takeScreenshot(0, context.getMainExecutor(),
                        new AccessibilityService.TakeScreenshotCallback() {
                    @Override
                    public void onSuccess(AccessibilityService.ScreenshotResult screenshot) {
                        Log.d(TAG, "takeScreenshot success");
                    }
                    @Override
                    public void onFailure(int errorCode) {
                        Log.e(TAG, "takeScreenshot failure: " + errorCode);
                    }
                });
            } else if (ACTION_TAKE_SCREENSHOT_OF_WINDOW.equals(action)) {
                Log.d(TAG, "Triggering action: takeScreenshotOfWindow");
                int windowId = -1;
                var windows = getWindows();
                if (windows != null && !windows.isEmpty()) {
                    windowId = windows.get(0).getId();
                }
                takeScreenshotOfWindow(windowId, context.getMainExecutor(),
                        new AccessibilityService.TakeScreenshotCallback() {
                    @Override
                    public void onSuccess(AccessibilityService.ScreenshotResult screenshot) {
                        Log.d(TAG, "takeScreenshotOfWindow success");
                    }
                    @Override
                    public void onFailure(int errorCode) {
                        Log.e(TAG, "takeScreenshotOfWindow failure: " + errorCode);
                    }
                });
            } else if (ACTION_GLOBAL_ACTION_TAKE_SCREENSHOT.equals(action)) {
                Log.d(TAG, "Triggering action: performGlobalAction(GLOBAL_ACTION_TAKE_SCREENSHOT)");
                performGlobalAction(GLOBAL_ACTION_TAKE_SCREENSHOT);
            }
        }
    };

    @Override
    protected void onServiceConnected() {
        super.onServiceConnected();
        Log.d(TAG, "Service connected");

        AccessibilityServiceInfo info = new AccessibilityServiceInfo();
        info.eventTypes = AccessibilityEvent.TYPES_ALL_MASK;
        info.feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC;
        info.notificationTimeout = 100;
        setServiceInfo(info);

        IntentFilter filter = new IntentFilter();
        filter.addAction(TRIGGER_ACTION);
        filter.addAction(ACTION_TAKE_SCREENSHOT);
        filter.addAction(ACTION_TAKE_SCREENSHOT_OF_WINDOW);
        filter.addAction(ACTION_GLOBAL_ACTION_TAKE_SCREENSHOT);
        registerReceiver(mReceiver, filter, Context.RECEIVER_EXPORTED);
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        // Do nothing
    }

    @Override
    public void onInterrupt() {
        // Do nothing
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        try {
            unregisterReceiver(mReceiver);
        } catch (IllegalArgumentException e) {
            // Ignore if not registered
        }
    }
}
