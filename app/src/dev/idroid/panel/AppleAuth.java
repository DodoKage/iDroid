// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** The optional local Apple Account sign-in helper and its guest-side companion. */
final class AppleAuth {
    private static final String TAG = "iDroid";

    static final String ENABLED_PREFIX = "apple_auth_enabled_";
    static final int DEFAULT_PORT = 6969;
    static final int DEFAULT_NAC_PORT = 19836;
    static final String BINARY = "libidroidappleauth.so";
    static final String LOG_NAME = "apple-auth.log";
    static final String STATE_DIR = "apple-auth";

    private static final long READY_TIMEOUT_MS = 3_000L;
    private static final long READY_POLL_MS = 50L;
    private static final long STOP_TIMEOUT_MS = 500L;
    private static final Object LOCK = new Object();
    private static Process child;

    private AppleAuth() { }

    static final class Launch {
        static final Launch NONE = new Launch(Collections.emptyList());
        final List<String> options;

        Launch(List<String> options) {
            this.options = Collections.unmodifiableList(new ArrayList<>(options));
        }
    }

    static boolean supported(Device device) {
        return device != null && (device.ios() || device == Device.MAC);
    }

    static boolean enabled(Context c, Device device) {
        if (!supported(device)) return false;
        return c.getSharedPreferences("panel", Context.MODE_PRIVATE)
                .getBoolean(ENABLED_PREFIX + device.model, false)
                && binary(c).exists();
    }

    static boolean available(Context c) {
        return binary(c).canExecute();
    }

    static Launch start(Context c, File home, String serial) {
        File executable = binary(c);
        if (!executable.canExecute()) {
            Log.w(TAG, "Apple Account service unavailable: " + executable);
            return Launch.NONE;
        }
        if (home == null) return Launch.NONE;
        File state = new File(home, STATE_DIR);
        if (!state.isDirectory() && !state.mkdirs() && !state.isDirectory()) {
            Log.w(TAG, "Cannot create Apple Account state directory " + state);
            return Launch.NONE;
        }

        synchronized (LOCK) {
            stopLocked();
            List<String> command = new ArrayList<>();
            Collections.addAll(command, executable.getPath(),
                    "--state-dir", state.getPath(),
                    "--port", String.valueOf(DEFAULT_PORT),
                    "--nac-port", String.valueOf(DEFAULT_NAC_PORT),
                    "--log-file", new File(home, LOG_NAME).getPath());
            if (serial != null && !serial.isEmpty()) {
                Collections.addAll(command, "--serial", serial);
            }
            Process p;
            try {
                p = new ProcessBuilder(Pin.wrap(command))
                        .redirectErrorStream(true)
                        .redirectOutput(new File(home, LOG_NAME))
                        .start();
            } catch (IOException | SecurityException e) {
                Log.w(TAG, "Cannot start Apple Account service", e);
                return Launch.NONE;
            }
            child = p;

            long deadline = SystemClock.uptimeMillis() + READY_TIMEOUT_MS;
            boolean ready = false;
            while (SystemClock.uptimeMillis() < deadline) {
                if (!p.isAlive()) break;
                if (healthy()) {
                    ready = true;
                    break;
                }
                SystemClock.sleep(READY_POLL_MS);
            }
            if (!ready) {
                if (child == p) child = null;
                stopProcess(p);
                Log.w(TAG, "Apple Account service did not become ready");
                return Launch.NONE;
            }
            List<String> options = new ArrayList<>();
            Collections.addAll(options,
                    "--apple-auth",
                    "--apple-auth-port", String.valueOf(DEFAULT_PORT),
                    "--apple-auth-nac-port", String.valueOf(DEFAULT_NAC_PORT));
            return new Launch(options);
        }
    }

    static void stop() {
        synchronized (LOCK) {
            stopLocked();
        }
    }

    static boolean resetIdentity(Context c, File home) {
        synchronized (LOCK) {
            stopLocked();
        }
        if (home == null) return false;
        File state = new File(home, STATE_DIR);
        if (!available(c)) {
            boolean ok = FirmwareInstall.deleteTree(state);
            if (!ok) Log.w(TAG, "Cannot remove Apple Account state " + state);
            return ok;
        }
        File executable = binary(c);
        if (!state.isDirectory() && !state.mkdirs() && !state.isDirectory()) {
            Log.w(TAG, "Cannot create Apple Account state directory " + state);
            return false;
        }
        try {
            Process p = new ProcessBuilder(Pin.wrap(executable.getPath(),
                    "--state-dir", state.getPath(), "--reset-identity"))
                    .redirectErrorStream(true)
                    .redirectOutput(new File(home, LOG_NAME))
                    .start();
            if (!BootWait.exited(p, 10)) {
                p.destroy();
                if (!p.waitFor(STOP_TIMEOUT_MS, TimeUnit.MILLISECONDS)) p.destroyForcibly();
                return false;
            }
            return p.exitValue() == 0;
        } catch (IOException | SecurityException e) {
            Log.w(TAG, "Cannot reset Apple Account identity", e);
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static File binary(Context c) {
        return new File(c.getApplicationInfo().nativeLibraryDir, BINARY);
    }

    private static boolean healthy() {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(
                    "http://127.0.0.1:" + DEFAULT_PORT + "/health").openConnection();
            connection.setConnectTimeout(150);
            connection.setReadTimeout(150);
            connection.setUseCaches(false);
            connection.setRequestMethod("GET");
            int status = connection.getResponseCode();
            return status >= 200 && status < 300;
        } catch (IOException | SecurityException ignored) {
            return false;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private static void stopLocked() {
        Process p = child;
        child = null;
        if (p != null) stopProcess(p);
    }

    private static void stopProcess(Process p) {
        if (!p.isAlive()) return;
        p.destroy();
        try {
            if (!p.waitFor(STOP_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                p.waitFor(STOP_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            p.destroyForcibly();
        }
    }
}
