// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.json.JSONException;
import org.json.JSONObject;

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

    static boolean bundled(Context c, Device device) {
        if (!supported(device) || !available(c)) return false;
        String prefix = device == Device.MAC ? "appleauth-mac/" : "appleauth/";
        try (InputStream ignored = c.getAssets().open(prefix + "idroid-apple-auth.dylib")) {
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    static boolean enabled(Context c, Device device) {
        if (!supported(device)) return false;
        return c.getSharedPreferences("panel", Context.MODE_PRIVATE)
                .getBoolean(ENABLED_PREFIX + device.model, false)
                && bundled(c, device);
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
                        .redirectOutput(ProcessBuilder.Redirect.appendTo(new File(home, LOG_NAME)))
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
                if (healthy(DEFAULT_PORT) && healthy(DEFAULT_NAC_PORT) && p.isAlive()) {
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
            if (home == null) return false;
            stopLocked();
            return resetLocked(c, home);
        }
    }

    private static boolean resetLocked(Context c, File home) {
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
                    .redirectOutput(ProcessBuilder.Redirect.appendTo(new File(home, LOG_NAME)))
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

    // A direct loopback socket keeps this probe independent of HTTP proxies and
    // redirects. Read only the bounded, connection-close response from our daemon.
    private static boolean healthy(int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", port), 150);
            socket.setSoTimeout(150);
            String request = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
            socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            InputStream stream = socket.getInputStream();
            byte[] buffer = new byte[4096];
            int used = 0;
            long deadline = SystemClock.uptimeMillis() + 300;
            while (used < buffer.length) {
                if (SystemClock.uptimeMillis() >= deadline) return false;
                int n = stream.read(buffer, used, buffer.length - used);
                if (n < 0) break;
                used += n;
            }
            String reply = new String(buffer, 0, used, StandardCharsets.UTF_8);
            int separator = reply.indexOf("\r\n\r\n");
            if (used == buffer.length || !reply.startsWith("HTTP/1.1 200 ") || separator < 0)
                return false;
            JSONObject json = new JSONObject(reply.substring(separator + 4));
            String key = port == DEFAULT_PORT ? "provisioned" : "session_ready";
            return Boolean.TRUE.equals(json.opt("ok")) && json.opt(key) instanceof Boolean;
        } catch (IOException | JSONException | SecurityException ignored) {
            return false;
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
