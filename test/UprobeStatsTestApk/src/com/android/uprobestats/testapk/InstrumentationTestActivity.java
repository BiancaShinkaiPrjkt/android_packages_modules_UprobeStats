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

package com.android.uprobestats.testapk;

import android.app.Activity;
import android.app.ActivityManager;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

public class InstrumentationTestActivity extends Activity {
    private static final String TAG = "InstrumentationTestActivity";
    public static final String ACTION_TRIGGER_FRAMEWORK =
            "com.android.uprobestats.testapk.TRIGGER_FRAMEWORK";
    public static final String ACTION_TRIGGER_KILL_BACKGROUND_PROCESSES =
            "com.android.uprobestats.testapk.TRIGGER_KILL_BACKGROUND_PROCESSES";
    public static final String ACTION_TRIGGER_CUSTOM =
            "com.android.uprobestats.testapk.TRIGGER_CUSTOM";
    public static final String ACTION_TRIGGER_STATIC_METHOD =
            "com.android.uprobestats.testapk.TRIGGER_STATIC_METHOD";
    public static final String ACTION_TRIGGER_STATIC_METHOD_JIT =
            "com.android.uprobestats.testapk.TRIGGER_STATIC_METHOD_JIT";
    public static final String ACTION_TRIGGER_PRIMITIVES =
            "com.android.uprobestats.testapk.TRIGGER_PRIMITIVES";
    public static final String ACTION_TRIGGER_PRIMITIVES_AOT =
            "com.android.uprobestats.testapk.TRIGGER_PRIMITIVES_AOT";
    public static final String ACTION_TRIGGER_PRIMITIVES_JIT =
            "com.android.uprobestats.testapk.TRIGGER_PRIMITIVES_JIT";
    public static final String ACTION_TRIGGER_PRIMITIVES_JIT2 =
            "com.android.uprobestats.testapk.TRIGGER_PRIMITIVES_JIT2";
    public static final String ACTION_TRIGGER_PRIMITIVES_BOTH =
            "com.android.uprobestats.testapk.TRIGGER_PRIMITIVES_BOTH";
    public static final String ACTION_TRIGGER_STRINGS =
            "com.android.uprobestats.testapk.TRIGGER_STRINGS";
    public static final String ACTION_TRIGGER_ARRAYS =
            "com.android.uprobestats.testapk.TRIGGER_ARRAYS";
    public static final String ACTION_TRIGGER_STACK_SPILLED =
            "com.android.uprobestats.testapk.TRIGGER_STACK_SPILLED";
    public static final String ACTION_TRIGGER_STACK_SPILLED_ARRAY =
            "com.android.uprobestats.testapk.TRIGGER_STACK_SPILLED_ARRAY";
    public static final String EXTRA_INT_VAL = "intVal";
    public static final String EXTRA_BOOL_VAL = "boolVal";
    public static final String EXTRA_LONG_VAL = "longVal";
    public static final String EXTRA_STRING_VAL = "stringVal";
    public static final String EXTRA_ARRAY_VAL = "arrayVal";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG, "onCreate called");
    }

    @Override
    protected void onStart() {
        super.onStart();
        Log.i(TAG, "onStart called");
        handleIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        Log.i(
                TAG,
                "onNewIntent called with action: "
                        + (intent != null ? intent.getAction() : "null"));
        handleIntent(intent);
    }

    private void handleIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        String actionToTake = intent.getStringExtra("action");
        if (actionToTake == null) {
            return;
        }

        switch (actionToTake) {
            case ACTION_TRIGGER_FRAMEWORK:
                Log.i(TAG, "Triggering framework method");
                ActivityManager.isUserAMonkey();
                break;
            case ACTION_TRIGGER_KILL_BACKGROUND_PROCESSES:
                Log.i(TAG, "Triggering killBackgroundProcesses");
                ActivityManager am = getSystemService(ActivityManager.class);
                if (am != null) {
                    am.killBackgroundProcesses("com.android.uprobestats.testapk");
                }
                break;
            case ACTION_TRIGGER_CUSTOM:
                Log.i(TAG, "Triggering custom method");
                customMethodToTrace();
                break;
            case ACTION_TRIGGER_STATIC_METHOD:
            case ACTION_TRIGGER_STATIC_METHOD_JIT:
            case ACTION_TRIGGER_PRIMITIVES:
            case ACTION_TRIGGER_PRIMITIVES_AOT:
            case ACTION_TRIGGER_PRIMITIVES_JIT:
                int intVal = intent.getIntExtra(EXTRA_INT_VAL, 0);
                boolean boolVal = intent.getBooleanExtra(EXTRA_BOOL_VAL, false);
                long longVal = intent.getLongExtra(EXTRA_LONG_VAL, 0);
                Log.i(
                        TAG,
                        "Triggering primitives method with intVal: "
                                + intVal
                                + " boolVal: "
                                + boolVal
                                + " longVal: "
                                + longVal);

                if (actionToTake.equals(ACTION_TRIGGER_STATIC_METHOD)) {
                    testStaticArgs(intVal, boolVal, longVal);
                } else if (actionToTake.equals(ACTION_TRIGGER_PRIMITIVES)) {
                    testPrimitiveArgs(intVal, boolVal, longVal);
                } else if (actionToTake.equals(ACTION_TRIGGER_PRIMITIVES_JIT)) {
                    for (int i = 0; i < 1500; i++) {
                        testPrimitiveArgs(intVal, boolVal, longVal);
                    }
                } else if (actionToTake.equals(ACTION_TRIGGER_PRIMITIVES_AOT)) {
                    testPrimitiveArgsAot(intVal, boolVal, longVal);
                } else {
                    throw new IllegalArgumentException("Unknown action: " + actionToTake);
                }
                break;
            case ACTION_TRIGGER_PRIMITIVES_JIT2:
                intVal = intent.getIntExtra(EXTRA_INT_VAL, 0);
                boolVal = intent.getBooleanExtra(EXTRA_BOOL_VAL, false);
                longVal = intent.getLongExtra(EXTRA_LONG_VAL, 0);
                Log.i(
                        TAG,
                        "Triggering primitives method JIT2 with intVal: "
                                + intVal
                                + " boolVal: "
                                + boolVal
                                + " longVal: "
                                + longVal);
                testPrimitiveArgsJit2(intVal, boolVal, longVal);
                break;
            case ACTION_TRIGGER_PRIMITIVES_BOTH:
                intVal = intent.getIntExtra(EXTRA_INT_VAL, 0);
                boolVal = intent.getBooleanExtra(EXTRA_BOOL_VAL, false);
                longVal = intent.getLongExtra(EXTRA_LONG_VAL, 0);
                Log.i(
                        TAG,
                        "Triggering primitives method BOTH with intVal: "
                                + intVal
                                + " boolVal: "
                                + boolVal
                                + " longVal: "
                                + longVal);
                testPrimitiveArgs(intVal, boolVal, longVal);
                testPrimitiveArgsJit2(intVal + 101, !boolVal, longVal + 1001L);
                break;
            case ACTION_TRIGGER_STRINGS:
                String stringVal = intent.getStringExtra(EXTRA_STRING_VAL);
                Log.i(TAG, "Triggering strings method with stringVal: " + stringVal);
                testStringArg(stringVal);
                break;
            case ACTION_TRIGGER_ARRAYS:
                String hexStr = intent.getStringExtra(EXTRA_ARRAY_VAL);
                byte[] arrayVal = hexStr != null ? hexStringToByteArray(hexStr) : null;
                Log.i(
                        TAG,
                        "Triggering arrays method with arrayVal length: "
                                + (arrayVal != null ? arrayVal.length : "null"));
                testArrayArg(1, 2L, 3, "dummy", arrayVal);
                break;
            case ACTION_TRIGGER_STACK_SPILLED:
                int stackInt = intent.getIntExtra(EXTRA_INT_VAL, 0);
                String stackStr = intent.getStringExtra(EXTRA_STRING_VAL);
                Log.i(
                        TAG,
                        "Triggering stack spilled method with stackInt: "
                                + stackInt
                                + " stackStr: "
                                + stackStr);
                testStackSpilledArgs(1, 2, 3, 4, 5, 6, 7, stackInt, stackStr);
                break;
            case ACTION_TRIGGER_STACK_SPILLED_ARRAY:
                String arrayHexStr = intent.getStringExtra(EXTRA_ARRAY_VAL);
                byte[] stackArrayVal =
                        arrayHexStr != null ? hexStringToByteArray(arrayHexStr) : null;
                Log.i(
                        TAG,
                        "Triggering stack spilled array method with length: "
                                + (stackArrayVal != null ? stackArrayVal.length : "null"));
                testStackSpilledArray(1, 2, 3, 4, 5, 6, stackArrayVal);
                break;
            default:
                throw new IllegalArgumentException("Unknown action: " + actionToTake);
        }
    }

    public void customMethodToTrace() {
        Log.i(TAG, "customMethodToTrace called");
    }

    public void testPrimitiveArgs(int intVal, boolean boolVal, long longVal) {
        Log.i(TAG, "testPrimitiveArgs called");
    }

    public void testPrimitiveArgsAot(int intVal, boolean boolVal, long longVal) {
        Log.i(TAG, "testPrimitiveArgsAot called");
    }

    public void testPrimitiveArgsJit2(int intVal, boolean boolVal, long longVal) {
        Log.i(TAG, "testPrimitiveArgsJit2 called");
    }

    public static void testStaticArgs(int intVal, boolean boolVal, long longVal) {
        Log.i(TAG, "testStaticArgs called with " + intVal + " " + boolVal + " " + longVal);
    }


    public void testStringArg(String s) {
        Log.i(TAG, "testStringArg called with " + s);
    }

    public void testArrayArg(int f1, long f2, int f3, String f4, byte[] f5) {
        Log.i(TAG, "testArrayArg called with length " + (f5 != null ? f5.length : "null"));
    }

    public void testStackSpilledArgs(
            int p1, int p2, int p3, int p4, int p5, int p6, int p7, int stackInt, String stackStr) {
        Log.i(
                TAG,
                "testStackSpilledArgs called with p1-p7="
                        + p1
                        + ".."
                        + p7
                        + " stackInt="
                        + stackInt
                        + " stackStr="
                        + stackStr);
    }

    public void testStackSpilledArray(
            int p1, int p2, int p3, int p4, int p5, int p6, byte[] stackArray) {
        Log.i(
                TAG,
                "testStackSpilledArray called with p1-p6="
                        + p1
                        + ".."
                        + p6
                        + " stackArray length="
                        + (stackArray != null ? stackArray.length : "null"));
    }

    private static byte[] hexStringToByteArray(String s) {
        int len = s.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4)
                                 + Character.digit(s.charAt(i+1), 16));
        }
        return data;
    }
}
