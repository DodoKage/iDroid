// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.os.SystemClock;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.json.JSONException;
import org.json.JSONObject;

/** The optional local Apple Account, App Store, and offline FairPlay helper. */
final class AppleAuth {
    private static final String TAG = "iDroid";

    static final String ENABLED_PREFIX = "apple_auth_enabled_";
    static final int DEFAULT_PORT = 6969;
    static final int DEFAULT_NAC_PORT = 19836;
    static final int DEFAULT_FAIRPLAY_PORT = 6968;
    static final String DEFAULT_STOREFRONT = "143465-19,29";
    static final int MAX_FAIRPLAY_IMPORT_BYTES = 2 * 1024 * 1024;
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

    static final class Status {
        boolean running;
        boolean provisioned;
        boolean storeProvisioned;
        boolean sapReady;
        boolean configuratorAuthenticated;
        boolean fairplayAvailable;
        int fairplayCredentials;
        boolean nacReady;
        String serialNumber = "";
        String storefront = DEFAULT_STOREFRONT;
    }

    static final class Result {
        final boolean ok;
        final boolean needs2fa;
        final String message;

        Result(boolean ok, boolean needs2fa, String message) {
            this.ok = ok;
            this.needs2fa = needs2fa;
            this.message = message != null ? message : "";
        }
    }

    private static final class HttpReply {
        final int status;
        final String body;

        HttpReply(int status, String body) {
            this.status = status;
            this.body = body;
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
                    "--fairplay-port", String.valueOf(DEFAULT_FAIRPLAY_PORT),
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
                if (healthy(DEFAULT_PORT) && healthy(DEFAULT_NAC_PORT)
                        && healthy(DEFAULT_FAIRPLAY_PORT) && p.isAlive()) {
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
                    "--apple-auth-nac-port", String.valueOf(DEFAULT_NAC_PORT),
                    "--apple-auth-fairplay-port", String.valueOf(DEFAULT_FAIRPLAY_PORT));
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

    static Status fetchStatus(File home) {
        Status s = new Status();
        s.storefront = readLocalStorefront(home);
        HttpReply health = loopbackRequest(DEFAULT_PORT, "GET", "/health", null, null, 1_000);
        if (health != null && health.status == 200) {
            try {
                JSONObject j = new JSONObject(health.body);
                if (j.optBoolean("ok", false)) {
                    s.running = true;
                    s.provisioned = j.optBoolean("provisioned", false);
                    s.storeProvisioned = j.optBoolean("store_provisioned", false);
                    s.sapReady = j.optBoolean("sap_ready", false);
                    s.configuratorAuthenticated = j.optBoolean("configurator_authenticated", false);
                    s.fairplayAvailable = j.optBoolean("fairplay_available", false);
                    s.nacReady = j.optBoolean("nac_ready", false);
                    s.serialNumber = j.optString("serial_number", "");
                }
            } catch (JSONException ignored) { }
        }
        if (s.running) {
            HttpReply cfg = loopbackRequest(DEFAULT_PORT, "GET", "/v1/config", null, null, 1_000);
            if (cfg != null && cfg.status == 200) {
                try {
                    JSONObject j = new JSONObject(cfg.body);
                    String sf = j.optString("storefront", "");
                    if (!sf.isEmpty()) s.storefront = sf;
                } catch (JSONException ignored) { }
            }
            HttpReply fp = loopbackRequest(DEFAULT_FAIRPLAY_PORT, "GET", "/v1/fairplay/status", null, null, 1_000);
            if (fp != null && fp.status == 200) {
                try {
                    JSONObject j = new JSONObject(fp.body);
                    s.fairplayAvailable = j.optBoolean("available", s.fairplayAvailable);
                    s.fairplayCredentials = j.optInt("credentials", 0);
                } catch (JSONException ignored) { }
            }
        }
        return s;
    }

    static Result importFairPlay(byte[] data, boolean replace) {
        if (data == null || data.length == 0 || data.length > MAX_FAIRPLAY_IMPORT_BYTES) {
            return new Result(false, false, "invalid file size");
        }
        String path = replace ? "/v1/fairplay/import?replace=1" : "/v1/fairplay/import";
        HttpReply reply = loopbackRequest(DEFAULT_FAIRPLAY_PORT, "POST", path,
                "application/octet-stream", data, 15_000);
        return parseJsonResult(reply);
    }

    static Result eraseFairPlay() {
        HttpReply reply = loopbackRequest(DEFAULT_FAIRPLAY_PORT, "POST", "/v1/fairplay/erase",
                "application/json", "{}".getBytes(StandardCharsets.UTF_8), 5_000);
        return parseJsonResult(reply);
    }

    static Result autoEnrollFairPlay(boolean force) {
        String body = force ? "{\"force\":true}" : "{}";
        HttpReply reply = loopbackRequest(DEFAULT_FAIRPLAY_PORT, "POST", "/v1/fairplay/auto_enroll",
                "application/json", body.getBytes(StandardCharsets.UTF_8), 30_000);
        return parseJsonResult(reply);
    }

    static Result configuratorAuth(String appleId, String password, String code) {
        try {
            JSONObject body = new JSONObject();
            body.put("email", appleId != null ? appleId.trim() : "");
            body.put("password", password != null ? password : "");
            if (code != null && !code.trim().isEmpty()) {
                body.put("code", code.trim());
            }
            HttpReply reply = loopbackRequest(DEFAULT_PORT, "POST", "/v1/configurator/auth",
                    "application/json", body.toString().getBytes(StandardCharsets.UTF_8), 45_000);
            return parseJsonResult(reply);
        } catch (JSONException e) {
            return new Result(false, false, e.getMessage());
        }
    }

    static Result configuratorErase() {
        HttpReply reply = loopbackRequest(DEFAULT_PORT, "POST", "/v1/configurator/erase",
                "application/json", "{}".getBytes(StandardCharsets.UTF_8), 5_000);
        return parseJsonResult(reply);
    }

    static boolean setStorefront(File home, String storefront) {
        if (storefront == null || storefront.trim().isEmpty()) return false;
        String clean = storefront.trim();
        writeLocalStorefront(home, clean);
        try {
            JSONObject body = new JSONObject();
            body.put("storefront", clean);
            HttpReply reply = loopbackRequest(DEFAULT_PORT, "POST", "/v1/config",
                    "application/json", body.toString().getBytes(StandardCharsets.UTF_8), 2_000);
            if (reply != null) return reply.status == 200;
        } catch (JSONException ignored) { }
        return true;
    }

    private static String readLocalStorefront(File home) {
        if (home == null) return DEFAULT_STOREFRONT;
        File f = new File(new File(home, STATE_DIR), "storefront.txt");
        if (!f.isFile()) return DEFAULT_STOREFRONT;
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[64];
            int n = in.read(buf);
            if (n > 0) {
                String v = new String(buf, 0, n, StandardCharsets.UTF_8).trim();
                if (!v.isEmpty()) return v;
            }
        } catch (IOException ignored) { }
        return DEFAULT_STOREFRONT;
    }

    private static void writeLocalStorefront(File home, String storefront) {
        if (home == null) return;
        File dir = new File(home, STATE_DIR);
        if (!dir.isDirectory() && !dir.mkdirs()) return;
        File f = new File(dir, "storefront.txt");
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write((storefront + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) { }
    }

    private static Result parseJsonResult(HttpReply reply) {
        if (reply == null) {
            return new Result(false, false, "");
        }
        try {
            JSONObject j = new JSONObject(reply.body);
            boolean ok = reply.status == 200 && j.optBoolean("ok", false);
            boolean needs2fa = j.optBoolean("needs_2fa", false);
            String err = j.optString("error", j.optString("message", ""));
            return new Result(ok, needs2fa, err);
        } catch (JSONException e) {
            return new Result(reply.status == 200, false, reply.body);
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

    // A direct loopback socket keeps probes and control requests independent of
    // HTTP proxies and redirects.
    private static HttpReply loopbackRequest(int port, String method, String path,
                                             String contentType, byte[] body, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", port), Math.min(timeoutMs, 1_500));
            socket.setSoTimeout(timeoutMs);
            StringBuilder head = new StringBuilder();
            head.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
            head.append("Host: 127.0.0.1\r\n");
            head.append("Connection: close\r\n");
            if (contentType != null && !contentType.isEmpty()) {
                head.append("Content-Type: ").append(contentType).append("\r\n");
            }
            if (body != null) {
                head.append("Content-Length: ").append(body.length).append("\r\n");
            }
            head.append("\r\n");
            OutputStream out = socket.getOutputStream();
            out.write(head.toString().getBytes(StandardCharsets.US_ASCII));
            if (body != null && body.length > 0) {
                out.write(body);
            }
            out.flush();

            InputStream in = socket.getInputStream();
            ByteArrayOutputStream raw = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            while (total < 128 * 1024) {
                int n = in.read(buf);
                if (n < 0) break;
                raw.write(buf, 0, n);
                total += n;
            }
            String reply = raw.toString(StandardCharsets.UTF_8.name());
            int sep = reply.indexOf("\r\n\r\n");
            if (sep < 0 || !reply.startsWith("HTTP/1.")) return null;
            int sp1 = reply.indexOf(' ');
            int sp2 = sp1 > 0 ? reply.indexOf(' ', sp1 + 1) : -1;
            int eol = reply.indexOf("\r\n");
            if (sp1 < 0 || eol < 0) return null;
            int end = (sp2 > sp1 && sp2 < eol) ? sp2 : eol;
            int status = Integer.parseInt(reply.substring(sp1 + 1, end).trim());
            return new HttpReply(status, reply.substring(sep + 4));
        } catch (IOException | NumberFormatException | SecurityException ignored) {
            return null;
        }
    }

    private static boolean healthy(int port) {
        HttpReply reply = loopbackRequest(port, "GET", "/health", null, null, 250);
        if (reply == null || reply.status != 200) return false;
        try {
            JSONObject json = new JSONObject(reply.body);
            if (!Boolean.TRUE.equals(json.opt("ok"))) return false;
            if (port == DEFAULT_PORT) return json.opt("provisioned") instanceof Boolean;
            if (port == DEFAULT_NAC_PORT) return json.opt("session_ready") instanceof Boolean;
            if (port == DEFAULT_FAIRPLAY_PORT) return json.opt("available") instanceof Boolean;
            return true;
        } catch (JSONException ignored) {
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
