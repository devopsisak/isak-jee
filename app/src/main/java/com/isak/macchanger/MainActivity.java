package com.isak.macchanger;

import android.app.Activity;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

public class MainActivity extends Activity {

    private static final String SERVER_URL = "https://macisak.pythonanywhere.com/api/status/";

    /* >>> ONLY CHANGE THIS: put your 64-character sha256 hash between the quotes <<< */
    private static final String PASS_HASH = "7c0b46b25fb11caa0ae435e8c14fa400a062bc37443ba996dbb84479e6ce40cd";

    private static final String PREFS = "macchanger";
    private static final Pattern MAC_RE = Pattern.compile("^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$");
    private static final Pattern IFACE_RE = Pattern.compile("^[A-Za-z0-9_.-]{1,15}$");

    private final Handler ui = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;

    private volatile boolean running = true;
    private volatile boolean killing = false;
    private volatile boolean rooted = false;
    private int tries = 0;

    private EditText etPass, etIface, etNewMac;
    private TextView tvRoot, tvOrig, tvCur, tvStatus;
    private Button btnRandom, btnApply, btnRestore, btnRefresh;

    /* ================= lifecycle ================= */

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        setContentView(textScreen("Checking..."));

        new Thread(() -> {
            if (!serverAllowed()) {
                killing = true;
                restoreAllChanged();
                ui.post(() -> {
                    setContentView(textScreen("This app is disabled by the owner."));
                    ui.postDelayed(this::closeApp, 2500);
                });
                return;
            }
            startWatcher();
            ui.post(this::showLogin);
        }).start();
    }

    @Override
    protected void onDestroy() {
        running = false;
        super.onDestroy();
    }

    private void closeApp() {
        running = false;
        finishAndRemoveTask();
        ui.postDelayed(() -> android.os.Process.killProcess(android.os.Process.myPid()), 400);
    }

    /* ================= server on/off switch ================= */

    /* true = allowed (or no internet / unknown), false = owner switched OFF */
    private boolean serverAllowed() {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(SERVER_URL).openConnection();
            c.setConnectTimeout(2500);
            c.setReadTimeout(2500);
            c.setUseCaches(false);
            c.setRequestMethod("GET");
            c.setRequestProperty("Cache-Control", "no-cache");
            if (c.getResponseCode() != 200) return true;
            InputStream in = c.getInputStream();
            BufferedReader r = new BufferedReader(new InputStreamReader(in));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = r.readLine()) != null) sb.append(line);
            r.close();
            String body = sb.toString().replace(" ", "");
            return !body.contains("\"enabled\":false");
        } catch (Exception e) {
            return true;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /* every 4 seconds: if OFF -> restore original MAC, then close */
    private void startWatcher() {
        new Thread(() -> {
            while (running) {
                try {
                    Thread.sleep(4000);
                } catch (InterruptedException e) {
                    return;
                }
                if (!running) return;
                if (!serverAllowed()) {
                    killing = true;
                    restoreAllChanged();
                    ui.post(() -> {
                        setContentView(textScreen("This app is disabled by the owner."));
                        ui.postDelayed(this::closeApp, 2000);
                    });
                    return;
                }
            }
        }).start();
    }

    /* ================= shell / root helpers ================= */

    private static class Res {
        int code = -1;
        String out = "";
    }

    private Res sh(String cmd, boolean root, int timeoutSec) {
        Res res = new Res();
        try {
            String[] args = root ? new String[]{"su", "-c", cmd} : new String[]{"sh", "-c", cmd};
            final Process p = new ProcessBuilder(args).redirectErrorStream(true).start();
            final StringBuilder sb = new StringBuilder();
            Thread rd = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        synchronized (sb) {
                            sb.append(line).append('\n');
                        }
                    }
                } catch (Exception ignored) {
                }
            });
            rd.start();
            if (p.waitFor(timeoutSec, TimeUnit.SECONDS)) {
                res.code = p.exitValue();
            } else {
                p.destroyForcibly();
                res.code = -2;
            }
            rd.join(1000);
            synchronized (sb) {
                res.out = sb.toString().trim();
            }
        } catch (Exception e) {
            res.out = String.valueOf(e.getMessage());
        }
        return res;
    }

    private boolean isRoot() {
        Res r = sh("id", true, 30);
        return r.code == 0 && r.out.contains("uid=0");
    }

    private static String parseMac(String s) {
        if (s == null) return null;
        for (String line : s.split("\n")) {
            String t = line.trim();
            if (MAC_RE.matcher(t).matches()) return t.toUpperCase(Locale.US);
        }
        return null;
    }

    private String readMac(String iface, boolean root) {
        String cmd = "cat /sys/class/net/" + iface + "/address";
        String m = parseMac(sh(cmd, false, 5).out);
        if (m == null && root) m = parseMac(sh(cmd, true, 15).out);
        return m;
    }

    private static String setCmd(String i, String m) {
        return "(ip link set " + i + " address " + m + " || ifconfig " + i + " hw ether " + m + ")";
    }

    /* tries two methods, then verifies by reading the MAC back */
    private boolean changeMac(String iface, String mac) {
        String[] scripts = {
                "svc wifi disable; sleep 1; ip link set " + iface + " down; " + setCmd(iface, mac)
                        + "; ip link set " + iface + " up; sleep 1; svc wifi enable",
                "ip link set " + iface + " down; " + setCmd(iface, mac) + "; ip link set " + iface + " up"
        };
        for (String s : scripts) {
            sh(s, true, 40);
            try {
                Thread.sleep(3000);
            } catch (InterruptedException ignored) {
            }
            String now = readMac(iface, true);
            if (mac.equalsIgnoreCase(now)) return true;
        }
        return false;
    }

    /* owner switched OFF: put back original MAC on every interface this app changed */
    private void restoreAllChanged() {
        Map<String, ?> all = prefs.getAll();
        boolean any = false;
        for (String k : all.keySet()) {
            if (k.startsWith("changed_")) any = true;
        }
        if (!any) return;
        if (!isRoot()) return;
        for (String k : all.keySet()) {
            if (!k.startsWith("changed_")) continue;
            String iface = k.substring(8);
            String orig = prefs.getString("orig_" + iface, null);
            if (orig == null || !IFACE_RE.matcher(iface).matches()) continue;
            if (changeMac(iface, orig)) prefs.edit().remove(k).apply();
        }
    }

    /* ================= password ================= */

    private static String sha256(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte x : d) sb.append(String.format(Locale.US, "%02x", x & 0xFF));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private void showLogin() {
        LinearLayout root = column();
        root.addView(label("Enter password", 20, true));
        etPass = new EditText(this);
        etPass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        etPass.setSingleLine(true);
        root.addView(etPass);

        Button ok = button("Unlock");
        ok.setOnClickListener(v -> {
            String t = etPass.getText().toString();
            if (t.isEmpty()) return;
            if (sha256(t).equalsIgnoreCase(PASS_HASH)) {
                showMain();
            } else {
                etPass.setText("");
                tries++;
                if (tries >= 3) {
                    Toast.makeText(this, "Too many wrong attempts.", Toast.LENGTH_LONG).show();
                    closeApp();
                } else {
                    Toast.makeText(this, "Wrong password.", Toast.LENGTH_SHORT).show();
                }
            }
        });
        root.addView(ok);
        setContentView(wrap(root));
    }

    /* ================= main screen ================= */

    private void showMain() {
        LinearLayout root = column();
        root.addView(label("MAC Address Changer", 20, true));

        tvRoot = label("Root: checking...", 14, false);
        root.addView(tvRoot);

        root.addView(label("Interface (usually wlan0):", 14, false));
        etIface = new EditText(this);
        etIface.setText("wlan0");
        etIface.setSingleLine(true);
        root.addView(etIface);

        tvOrig = label("Original MAC: -", 15, false);
        tvCur = label("Current MAC: -", 15, false);
        root.addView(tvOrig);
        root.addView(tvCur);

        root.addView(label("New MAC address:", 14, false));
        etNewMac = new EditText(this);
        etNewMac.setSingleLine(true);
        etNewMac.setHint("02:1A:2B:3C:4D:5E");
        etNewMac.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        root.addView(etNewMac);

        btnRandom = button("Random MAC");
        btnApply = button("Apply (Change MAC)");
        btnRestore = button("Restore Original");
        btnRefresh = button("Refresh");
        root.addView(btnRandom);
        root.addView(btnApply);
        root.addView(btnRestore);
        root.addView(btnRefresh);

        tvStatus = label("Choose Random or type a MAC, then Apply.", 14, false);
        root.addView(tvStatus);

        btnRandom.setOnClickListener(v -> doRandom());
        btnApply.setOnClickListener(v -> doApply());
        btnRestore.setOnClickListener(v -> doRestore());
        btnRefresh.setOnClickListener(v -> refresh(null));

        setContentView(wrap(root));
        refresh(null);
    }

    private String ifaceOrNull() {
        String i = etIface.getText().toString().trim();
        if (!IFACE_RE.matcher(i).matches()) {
            tvStatus.setText("Wrong interface name. Example: wlan0");
            return null;
        }
        return i;
    }

    private void refresh(final String msgAfter) {
        final String iface = ifaceOrNull();
        if (iface == null) return;
        setBusy(true);
        tvStatus.setText("Reading adapter info (allow root if asked)...");
        new Thread(() -> {
            boolean r = isRoot();
            rooted = r;
            String cur = readMac(iface, r);
            if (cur != null && !prefs.contains("orig_" + iface)
                    && !prefs.getBoolean("changed_" + iface, false)) {
                prefs.edit().putString("orig_" + iface, cur).apply();
            }
            final String orig = prefs.getString("orig_" + iface, null);
            ui.post(() -> {
                tvRoot.setText(r ? "Root: YES" : "Root: NO (MAC cannot be changed without root)");
                tvOrig.setText("Original MAC: " + (orig == null ? "Unknown" : orig));
                tvCur.setText("Current MAC: " + (cur == null ? "Unknown" : cur));
                tvStatus.setText(msgAfter != null ? msgAfter : "Refreshed.");
                setBusy(false);
            });
        }).start();
    }

    private void doRandom() {
        byte[] b = new byte[6];
        new SecureRandom().nextBytes(b);
        b[0] = (byte) ((b[0] & 0xFC) | 0x02);   /* unicast + locally administered */
        etNewMac.setText(String.format(Locale.US, "%02X:%02X:%02X:%02X:%02X:%02X",
                b[0] & 0xFF, b[1] & 0xFF, b[2] & 0xFF, b[3] & 0xFF, b[4] & 0xFF, b[5] & 0xFF));
        tvStatus.setText("Random MAC generated. Tap Apply to use it.");
    }

    private void doApply() {
        if (killing) return;
        final String iface = ifaceOrNull();
        if (iface == null) return;
        final String mac = parseMac(etNewMac.getText().toString().trim().replace('-', ':'));
        if (mac == null) {
            tvStatus.setText("Wrong MAC format. Example: 02:1A:2B:3C:4D:5E");
            return;
        }
        int first = Integer.parseInt(mac.substring(0, 2), 16);
        if ((first & 1) != 0) {
            tvStatus.setText("First byte must be even (02, 06, 0A, 0E).");
            return;
        }
        setBusy(true);
        tvStatus.setText("Changing MAC, please wait (about 20 seconds)...");
        new Thread(() -> {
            boolean r = isRoot();
            rooted = r;
            String msg;
            if (!r) {
                msg = "Root not available. Cannot change MAC.";
            } else {
                String cur = readMac(iface, true);
                if (cur != null && !prefs.contains("orig_" + iface)
                        && !prefs.getBoolean("changed_" + iface, false)) {
                    prefs.edit().putString("orig_" + iface, cur).apply();
                }
                boolean ok = changeMac(iface, mac);
                if (ok) {
                    prefs.edit().putBoolean("changed_" + iface, true).apply();
                    msg = "Done. MAC changed to " + mac;
                } else {
                    msg = "Failed. This phone/ROM does not allow changing the MAC, or root was denied.";
                }
            }
            final String m = msg;
            ui.post(() -> refresh(m));
        }).start();
    }

    private void doRestore() {
        if (killing) return;
        final String iface = ifaceOrNull();
        if (iface == null) return;
        final String orig = prefs.getString("orig_" + iface, null);
        if (orig == null) {
            tvStatus.setText("Original MAC is not saved yet. Tap Refresh first.");
            return;
        }
        setBusy(true);
        tvStatus.setText("Restoring original MAC, please wait...");
        new Thread(() -> {
            boolean r = isRoot();
            rooted = r;
            String msg;
            if (!r) {
                msg = "Root not available.";
            } else if (orig.equalsIgnoreCase(readMac(iface, true))) {
                prefs.edit().remove("changed_" + iface).apply();
                msg = "Already using the original MAC.";
            } else if (changeMac(iface, orig)) {
                prefs.edit().remove("changed_" + iface).apply();
                msg = "Done. Original MAC restored.";
            } else {
                msg = "Failed to restore. Restart the phone to get the original MAC back.";
            }
            final String m = msg;
            ui.post(() -> refresh(m));
        }).start();
    }

    private void setBusy(boolean busy) {
        Button[] all = {btnRandom, btnApply, btnRestore, btnRefresh};
        for (Button b : all) {
            if (b != null) b.setEnabled(!busy);
        }
    }

    /* ================= small UI helpers ================= */

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(18), dp(28), dp(18), dp(18));
        return l;
    }

    private View wrap(LinearLayout content) {
        ScrollView sv = new ScrollView(this);
        sv.addView(content);
        return sv;
    }

    private View textScreen(String msg) {
        LinearLayout l = column();
        l.setGravity(Gravity.CENTER);
        l.addView(label(msg, 18, true));
        return l;
    }

    private TextView label(String text, int sp, boolean bold) {
        TextView v = new TextView(this);
        v.setText(text);
        v.setTextSize(sp);
        v.setTextColor(0xFF222222);
        if (bold) v.setTypeface(null, Typeface.BOLD);
        v.setPadding(0, dp(8), 0, dp(2));
        return v;
    }

    private Button button(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8);
        b.setLayoutParams(lp);
        return b;
    }
}
