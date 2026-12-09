package com.velo.app;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.webkit.MimeTypeMap;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.Closeable;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Velo pairing + file saving.
 *
 * Pairing: the host advertises "velo-<code>" over mDNS and listens on a TCP port.
 * The joiner types the code, finds the service, connects and says "HELLO <code>".
 * After that the socket just relays the WebRTC offer/answer (one JSON line each way).
 * Once the data channel is open, JS calls stop() and this whole thing is torn down.
 */
@CapacitorPlugin(name = "Velo")
public class VeloPlugin extends Plugin {

    private static final String SERVICE_TYPE = "_velo._tcp.";
    private static final Pattern MDNS_NAME = Pattern.compile("[0-9a-fA-F-]{36}\\.local");

    private final ExecutorService io = Executors.newCachedThreadPool();
    private final Object lock = new Object();

    private NsdManager nsd;
    private WifiManager.MulticastLock mcast;
    private NsdManager.RegistrationListener regListener;
    private NsdManager.DiscoveryListener discListener;

    private ServerSocket server;
    private Socket sock;
    private Writer out;
    private int session = 0; // bumped on every start/stop so stale threads/callbacks bail out

    @Override
    public void load() {
        Context ctx = getContext();
        nsd = (NsdManager) ctx.getSystemService(Context.NSD_SERVICE);
        WifiManager wm = (WifiManager) ctx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        mcast = wm.createMulticastLock("velo");
        mcast.setReferenceCounted(false);
    }

    @Override
    protected void handleOnDestroy() {
        shutdown();
        for (OutputStream os : files.values()) closeQuietly(os);
        files.clear();
    }

    /* ------------------------------------------------------------------ */
    /*  Pairing                                                            */
    /* ------------------------------------------------------------------ */

    @PluginMethod
    public void startHost(final PluginCall call) {
        final String code = call.getString("code");
        if (code == null || !code.matches("\\d{4}")) { call.reject("Bad code"); return; }
        final int my = reset();
        mcast.acquire();
        call.resolve(); // failures after this point are reported through the "error" event

        io.execute(() -> {
            try {
                ServerSocket ss = new ServerSocket(0);
                synchronized (lock) {
                    if (my != session) { ss.close(); return; }
                    server = ss;
                }

                NsdServiceInfo info = new NsdServiceInfo();
                info.setServiceName("velo-" + code);
                info.setServiceType(SERVICE_TYPE);
                info.setPort(ss.getLocalPort());
                regListener = new NsdManager.RegistrationListener() {
                    @Override public void onServiceRegistered(NsdServiceInfo i) {}
                    @Override public void onRegistrationFailed(NsdServiceInfo i, int e) {
                        if (my == session) emit("error", "Couldn’t advertise on this network.");
                    }
                    @Override public void onServiceUnregistered(NsdServiceInfo i) {}
                    @Override public void onUnregistrationFailed(NsdServiceInfo i, int e) {}
                };
                nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, regListener);

                int bad = 0;
                while (my == session) {
                    Socket s = ss.accept(); // closed by reset() to break out
                    s.setSoTimeout(5000);
                    BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), "UTF-8"));
                    String line;
                    try { line = r.readLine(); } catch (IOException e) { line = null; }

                    if (line != null && line.equals("HELLO " + code)) {
                        s.setSoTimeout(0);
                        synchronized (lock) {
                            if (my != session) { s.close(); return; }
                            sock = s;
                            out = new OutputStreamWriter(s.getOutputStream(), "UTF-8");
                        }
                        stopAdvertising();   // code is single-use
                        ss.close();
                        emit("peer", null);
                        readLoop(r, my);
                        return;
                    }
                    closeQuietly(s);
                    if (++bad >= 3) {
                        if (my == session) { emit("error", "Too many wrong attempts. Start again."); shutdown(); }
                        return;
                    }
                }
            } catch (IOException e) {
                if (my == session) emit("error", "Pairing stopped unexpectedly.");
            }
        });
    }

    @SuppressWarnings("deprecation")
    @PluginMethod
    public void join(final PluginCall call) {
        final String code = call.getString("code");
        if (code == null || !code.matches("\\d{4}")) { call.reject("Bad code"); return; }
        final int my = reset();
        mcast.acquire();
        final String want = "velo-" + code;

        discListener = new NsdManager.DiscoveryListener() {
            @Override public void onDiscoveryStarted(String t) {}
            @Override public void onServiceFound(NsdServiceInfo s) {
                if (my != session || sock != null || !s.getServiceName().startsWith(want)) return;
                nsd.resolveService(s, new NsdManager.ResolveListener() {
                    @Override public void onResolveFailed(NsdServiceInfo i, int e) {}
                    @Override public void onServiceResolved(NsdServiceInfo r) {
                        connect(r.getHost(), r.getPort(), code, my);
                    }
                });
            }
            @Override public void onServiceLost(NsdServiceInfo s) {}
            @Override public void onDiscoveryStopped(String t) {}
            @Override public void onStartDiscoveryFailed(String t, int e) {
                if (my == session) emit("error", "Couldn’t search this network.");
            }
            @Override public void onStopDiscoveryFailed(String t, int e) {}
        };
        nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discListener);
        call.resolve();

        // give up after 15 s
        io.execute(() -> {
            try { Thread.sleep(15000); } catch (InterruptedException e) { return; }
            boolean timedOut;
            synchronized (lock) { timedOut = (my == session && sock == null); }
            if (timedOut) {
                emit("error", "No device found with that code. Same Wi-Fi? Code still showing?");
                shutdown();
            }
        });
    }

    private void connect(final InetAddress host, final int port, final String code, final int my) {
        io.execute(() -> {
            try {
                Socket s = new Socket();
                s.connect(new InetSocketAddress(host, port), 5000);
                synchronized (lock) {
                    if (my != session || sock != null) { s.close(); return; }
                    sock = s;
                    out = new OutputStreamWriter(s.getOutputStream(), "UTF-8");
                    out.write("HELLO " + code + "\n");
                    out.flush();
                }
                stopDiscovery();
                readLoop(new BufferedReader(new InputStreamReader(s.getInputStream(), "UTF-8")), my);
            } catch (IOException e) {
                if (my == session) emit("error", "Found the device but couldn’t connect.");
            }
        });
    }

    /** Relay one JSON line (offer or answer) to the other device. */
    @PluginMethod
    public void signal(final PluginCall call) {
        final String msg = call.getString("msg");
        if (msg == null) { call.reject("No message"); return; }
        io.execute(() -> {
            try {
                // WebView hides LAN IPs behind "<uuid>.local" names. Swap in the real address
                // so the other phone doesn't depend on mDNS resolution inside WebRTC.
                String ip = localIp();
                String fixed = ip == null ? msg : MDNS_NAME.matcher(msg).replaceAll(Matcher.quoteReplacement(ip));
                synchronized (lock) {
                    out.write(fixed + "\n");
                    out.flush();
                }
                call.resolve();
            } catch (Exception e) {
                call.reject("Send failed");
            }
        });
    }

    @PluginMethod
    public void stop(PluginCall call) {
        shutdown();
        call.resolve();
    }

    private void readLoop(BufferedReader r, int my) {
        try {
            String line;
            while (my == session && (line = r.readLine()) != null) {
                emit("signal", null, "msg", line);
            }
        } catch (IOException ignored) {}
        if (my == session) emit("error", "The other device disconnected.");
    }

    private int reset() {
        int my;
        synchronized (lock) {
            my = ++session;
            closeQuietly(server); server = null;
            closeQuietly(sock);   sock = null;
            out = null;
        }
        stopAdvertising();
        stopDiscovery();
        return my;
    }

    private void shutdown() {
        reset();
        if (mcast != null && mcast.isHeld()) mcast.release();
    }

    private void stopAdvertising() {
        NsdManager.RegistrationListener l = regListener; regListener = null;
        if (l != null) try { nsd.unregisterService(l); } catch (Exception ignored) {}
    }

    private void stopDiscovery() {
        NsdManager.DiscoveryListener l = discListener; discListener = null;
        if (l != null) try { nsd.stopServiceDiscovery(l); } catch (Exception ignored) {}
    }

    private String localIp() {
        String fallback = null;
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (!(a instanceof Inet4Address) || !a.isSiteLocalAddress()) continue;
                    String n = ni.getName();
                    // wlan0 = normal Wi-Fi; ap0/swlan0/wlan1 = this phone's own hotspot
                    if (n.startsWith("wlan") || n.startsWith("ap") || n.startsWith("swlan")) return a.getHostAddress();
                    if (fallback == null) fallback = a.getHostAddress();
                }
            }
        } catch (SocketException ignored) {}
        return fallback;
    }

    private void emit(String event, String message) { emit(event, message, null, null); }

    private void emit(String event, String message, String key, String value) {
        JSObject o = new JSObject();
        if (message != null) o.put("message", message);
        if (key != null) o.put(key, value);
        notifyListeners(event, o);
    }

    private static void closeQuietly(Closeable c) {
        if (c != null) try { c.close(); } catch (IOException ignored) {}
    }

    /* ------------------------------------------------------------------ */
    /*  Saving received files to Downloads/Velo                            */
    /* ------------------------------------------------------------------ */
    // Capacitor runs plugin methods one at a time on one thread, and the JS side awaits
    // each call, so chunks are written in order.

    private final Map<String, OutputStream> files = new HashMap<>();
    private final Map<String, Uri> uris = new HashMap<>();
    private final Map<String, File> paths = new HashMap<>();

    @PluginMethod
    public void beginFile(PluginCall call) {
        String id = call.getString("id");
        String name = cleanName(call.getString("name"));
        if (id == null) { call.reject("No id"); return; }
        try {
            // Derive MIME from the extension so MediaStore never appends a second extension.
            int dot = name.lastIndexOf('.');
            String mime = dot >= 0
                    ? MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substring(dot + 1).toLowerCase(Locale.ROOT))
                    : null;
            if (mime == null) mime = "application/octet-stream";

            OutputStream os;
            if (Build.VERSION.SDK_INT >= 29) {
                ContentValues v = new ContentValues();
                v.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                v.put(MediaStore.MediaColumns.MIME_TYPE, mime);
                v.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Velo");
                v.put(MediaStore.MediaColumns.IS_PENDING, 1);
                ContentResolver cr = getContext().getContentResolver();
                Uri u = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                if (u == null) throw new IOException("insert failed");
                os = new BufferedOutputStream(cr.openOutputStream(u));
                uris.put(id, u);
            } else {
                File dir = new File(getContext().getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "Velo");
                dir.mkdirs();
                File f = uniqueFile(dir, name);
                os = new BufferedOutputStream(new FileOutputStream(f));
                paths.put(id, f);
            }
            files.put(id, os);
            call.resolve();
        } catch (Exception e) {
            call.reject("Couldn’t create file");
        }
    }

    @PluginMethod
    public void writeChunk(PluginCall call) {
        OutputStream os = files.get(call.getString("id"));
        String data = call.getString("data");
        if (os == null || data == null) { call.reject("No open file"); return; }
        try {
            os.write(Base64.decode(data, Base64.DEFAULT));
            call.resolve();
        } catch (Exception e) {
            call.reject("Write failed");
        }
    }

    @PluginMethod
    public void endFile(PluginCall call) {
        String id = call.getString("id");
        Boolean okB = call.getBoolean("ok", true);
        boolean ok = okB == null || okB;
        closeQuietly(files.remove(id));
        Uri u = uris.remove(id);
        File f = paths.remove(id);
        ContentResolver cr = getContext().getContentResolver();
        if (u != null) {
            if (ok) {
                ContentValues v = new ContentValues();
                v.put(MediaStore.MediaColumns.IS_PENDING, 0);
                cr.update(u, v, null, null);
            } else {
                cr.delete(u, null, null);
            }
        }
        if (f != null && !ok) f.delete();
        call.resolve();
    }

    private static String cleanName(String n) {
        if (n == null) n = "file";
        n = n.replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]", "_").trim();
        if (n.isEmpty() || n.equals(".") || n.equals("..")) n = "file";
        return n.length() > 120 ? n.substring(n.length() - 120) : n;
    }

    private static File uniqueFile(File dir, String name) {
        File f = new File(dir, name);
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name, ext = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; f.exists(); i++) f = new File(dir, base + " (" + i + ")" + ext);
        return f;
    }
}
