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

package com.android.uprobestats.wakelock;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.PowerManager.WakeLock;
import android.util.Log;
import android.widget.Button;
import android.widget.LinearLayout;
import java.util.ArrayList;
import java.util.List;

public class MainActivity extends Activity {
    private static final String TAG = "WakelockAbuseMainActivity";
    private PowerManager powerManager;
    private static List<WakeLock> heldLocks = new ArrayList<>();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        powerManager = getSystemService(PowerManager.class);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);

        addButton(layout, "High Frequency", "HIGH_FREQUENCY");
        addButton(layout, "Long Held", "LONG_HELD");
        addButton(layout, "Multiple Simultaneous", "MULTIPLE_SIMULTANEOUS");
        addButton(layout, "Cycling", "CYCLING");
        addButton(layout, "Release All", "RELEASE_ALL");

        setContentView(layout);

        handleIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIntent(intent);
    }

    private void handleIntent(Intent intent) {
        String action = intent.getAction();
        if (action != null) {
            switch (action) {
                case "HIGH_FREQUENCY":
                    testHighFrequency();
                    break;
                case "LONG_HELD":
                    testLongHeld();
                    break;
                case "MULTIPLE_SIMULTANEOUS":
                    testMultipleSimultaneous();
                    break;
                case "CYCLING":
                    testCycling();
                    break;
                case "RELEASE_ALL":
                    releaseAll();
                    break;
            }
        }
    }

    private void addButton(LinearLayout layout, String text, String action) {
        Button button = new Button(this);
        button.setText(text);
        button.setOnClickListener(
                v -> {
                    Intent intent = new Intent(this, MainActivity.class);
                    intent.setAction(action);
                    startActivity(intent);
                });
        layout.addView(button);
    }

    private void testHighFrequency() {
        Log.d(TAG, "Starting high frequency test");
        WakeLock lock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Abuse:HighFreq");
        Handler handler = new Handler(Looper.getMainLooper());
        runHighFrequencyIteration(lock, handler, 0);
    }

    private void runHighFrequencyIteration(WakeLock lock, Handler handler, int iteration) {
        if (iteration >= 100) {
            Log.d(TAG, "Finished high frequency test");
            return;
        }
        lock.acquire();
        handler.postDelayed(
                () -> {
                    lock.release();
                    runHighFrequencyIteration(lock, handler, iteration + 1);
                },
                10);
    }

    private void testLongHeld() {
        Log.d(TAG, "Starting long held test");
        WakeLock lock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Abuse:LongHeld");
        lock.acquire();
        heldLocks.add(lock);
        Log.d(TAG, "Acquired long held lock");
    }

    private void testMultipleSimultaneous() {
        Log.d(TAG, "Starting multiple simultaneous test");
        for (int i = 0; i < 10; i++) {
            WakeLock lock =
                    powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Abuse:Multi:" + i);
            lock.acquire();
            heldLocks.add(lock);
        }
        Log.d(TAG, "Acquired 10 simultaneous locks");
    }

    private void testCycling() {
        Log.d(TAG, "Starting cycling test");
        Handler handler = new Handler(Looper.getMainLooper());
        runCyclingIteration(handler, 0);
    }

    private void runCyclingIteration(Handler handler, int iteration) {
        if (iteration >= 5) {
            Log.d(TAG, "Finished cycling test");
            return;
        }
        WakeLock lock =
                powerManager.newWakeLock(
                        PowerManager.PARTIAL_WAKE_LOCK, "Abuse:Cycle:" + iteration);
        lock.acquire();
        Log.d(TAG, "Acquired cycle lock " + iteration);
        handler.postDelayed(
                () -> {
                    lock.release();
                    Log.d(TAG, "Released cycle lock " + iteration);
                    runCyclingIteration(handler, iteration + 1);
                },
                3000);
    }

    private void releaseAll() {
        Log.d(TAG, "Releasing all locks");
        for (WakeLock lock : heldLocks) {
            if (lock.isHeld()) {
                lock.release();
            }
        }
        heldLocks.clear();
    }
}
