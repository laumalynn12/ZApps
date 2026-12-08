package com.termux.shared.android;

import android.Manifest;
import android.content.Context;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import android.provider.Settings;

import com.termux.shared.logger.Logger;

import java.io.BufferedReader;
import java.io.InputStreamReader;

/**
 * Utils for phantom processes added in android 12.
 *
 * https://github.com/termux/termux-app/issues/2366
 * https://issuetracker.google.com/u/1/issues/205156966#comment28
 * https://cs.android.com/android/_/android/platform/frameworks/base/+/09dcdad5
 * https://github.com/agnostic-apollo/Android-Docs/tree/master/ocs/apps/processes/phantom-cached-and-empty-processes.md
 */
public class PhantomProcessUtils {

    private static final String LOG_TAG = "PhantomProcessUtils";

    /**
     * If feature flag set to false, then will disable trimming of phantom process and processes using
     * excessive CPU. Flag is available on Pixel Android 12L beta 3 and Android 13. Availability on
     * other devices will depend on if other vendors merged the 09dcdad5 commit or not in their releases
     * and if they actually want to support the flag. Check {@link FeatureFlagUtils} javadocs for
     * more details.
     */
    public static final String FEATURE_FLAG_SETTINGS_ENABLE_MONITOR_PHANTOM_PROCS = "settings_enable_monitor_phantom_procs";

    /**
     * Maximum number of allowed phantom processes. It is also used as the label for the currently
     * enforced ActivityManagerConstants MAX_PHANTOM_PROCESSES value in the `dumpsys activity settings`
     * output.
     *
     * https://cs.android.com/android/platform/superproject/+/android-12.0.0_r4:frameworks/base/services/core/java/com/android/server/am/ActivityManagerConstants.java;l=574
     * https://cs.android.com/android/platform/superproject/+/android-12.0.0_r4:frameworks/base/services/core/java/com/android/server/am/ActivityManagerConstants.java;l=172
     */
    public static final String KEY_MAX_PHANTOM_PROCESSES = "max_phantom_processes";

    /**
     * Whether or not syncs (bulk set operations) for DeviceConfig are disabled currently. The value
     * is boolean (1 or 0). The value '1' means that DeviceConfig#setProperties(DeviceConfig.Properties)
     * will return {@code false}.
     *
     * https://cs.android.com/android/platform/superproject/+/android-12.0.0_r4:frameworks/base/core/java/android/provider/DeviceConfig.java
     * https://cs.android.com/android/platform/superproject/+/android-12.0.0_r4:frameworks/base/packages/SettingsProvider/src/com/android/providers/settings/SettingsProvider.java;l=1186
     * https://cs.android.com/android/platform/superproject/+/android-12.0.0_r4:frameworks/base/packages/SettingsProvider/src/com/android/providers/settings/SettingsProvider.java;l=1142
     */
    public static final String SETTINGS_GLOBAL_DEVICE_CONFIG_SYNC_DISABLED = "device_config_sync_disabled";

    /**
     * Get {@link #FEATURE_FLAG_SETTINGS_ENABLE_MONITOR_PHANTOM_PROCS} feature flag value.
     *
     * @param context The {@link Context} for operations.
     * @return Returns {@link FeatureFlagUtils.FeatureFlagValue}.
     */
    // Flag read as a plain Settings.Global string.
    @Nullable
    public static String getFeatureFlagMonitorPhantomProcsValueString(@NonNull Context context) {
        try {
            return Settings.Global.getString(context.getContentResolver(),
                FEATURE_FLAG_SETTINGS_ENABLE_MONITOR_PHANTOM_PROCS);
        } catch (Exception e) {
            Logger.logStackTraceWithMessage(LOG_TAG, "Failed to read phantom procs feature flag", e);
            return null;
        }
    }

    

    /**
     * Get currently enforced ActivityManagerConstants MAX_PHANTOM_PROCESSES value, defaults to 32.
     * Can be changed by modifying device config activity_manager namespace "max_phantom_processes" value.
     *
     * @param context The {@link Context} for operations.
     * @return Returns {@link Integer}.
     */
    // Same shell pipeline, run directly with Runtime.exec.
    @Nullable
    public static Integer getActivityManagerMaxPhantomProcesses(@NonNull Context context) {
        if (context.checkSelfPermission(Manifest.permission.DUMP) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            return null;
        }
        String script = "/system/bin/dumpsys activity settings | /system/bin/grep -iE '^[\\t ]+" + KEY_MAX_PHANTOM_PROCESSES + "=[0-9]+$' | /system/bin/cut -d = -f2";
        try {
            Process proc = Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", script});
            String out;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                out = reader.readLine();
            }
            proc.waitFor();
            if (out == null) return null;
            return Integer.parseInt(out.trim());
        } catch (Exception e) {
            Logger.logStackTraceWithMessage(LOG_TAG, "Failed to read max phantom processes", e);
            return null;
        }
    }

    /**
     * Get {@link #SETTINGS_GLOBAL_DEVICE_CONFIG_SYNC_DISABLED} settings value.
     *
     * @param context The {@link Context} for operations.
     * @return Returns {@link Integer}.
     */
    // Plain Settings.Global read.
    @Nullable
    public static Integer getSettingsGlobalDeviceConfigSyncDisabled(@NonNull Context context) {
        try {
            return Settings.Global.getInt(context.getContentResolver(),
                SETTINGS_GLOBAL_DEVICE_CONFIG_SYNC_DISABLED);
        } catch (Exception e) {
            return null;
        }
    }

}
