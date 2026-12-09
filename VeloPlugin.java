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

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Velo pairing + file saving.
 *
 * The host listens on ONE TCP port (8765 if free) and advertises "velo-<code>" over mDNS.
 *  - Another phone running Velo finds it by the code, connects, and sends the line "HELLO <code>".
 *  - A computer's browser opens http://<phone-ip>:<port> (this plugin serves the app page itself),
 *    the page opens a WebSocket back to the same port, and sends the text "HELLO <code>".
 * Either way the connection then just relays the WebRTC offer/answer (one JSON message each way).
 * Once the data channel is open, JS calls stop() and everything here is torn down.
 */
@CapacitorPlugin(name = "Velo")
public class VeloPlugin extends Plugin {

    private static final String SERVICE_TYPE = "_velo._tcp.";
    private static final int PREFERRED_PORT = 8765;
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final Pattern MDNS_NAME = Pattern.compile("[0-9a-fA-F-]{36}\\.local");

    private final ExecutorService io = Executors.newCachedThreadPool();
    private final Object lock = new Object();

    private NsdManager nsd;
    private WifiManager.MulticastLock mcast;
    private NsdManager.RegistrationListener regListener;
    private NsdManager.DiscoveryListener discListener;

    private ServerSocket server;
    private Socket sock;
    private Peer peer;
    private volatile boolean paired;
    private int session = 0; // bumped on every start/stop so stale threads/callbacks bail out
    private byte[] page;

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
    /*  Message transports                                                 */
    /* ------------------------------------------------------------------ */

    private interface Peer {
        String read() throws IOException;          // next message; null at end of stream
        void write(String msg) throws IOException;
        InetAddress remote();
    }

    /** Phone-to-phone: one message per line. */
    private static class RawPeer implements Peer {
        private final Socket s; private final InputStream in; private final OutputStream os;
        RawPeer(Socket s, InputStream in, OutputStream os) { this.s = s; this.in = in; this.os = os; }
        public String read() throws IOException { return readLine(in); }
        public void write(String m) throws IOException {
            synchronized (os) { os.write((m + "\n").getBytes(StandardCharsets.UTF_8)); os.flush(); }
        }
        public InetAddress remote() { return s.getInetAddress(); }
    }

    /** Browser-to-phone: minimal RFC 6455 server side (text frames only). */
    private static class WsPeer implements Peer {
        private final Socket s; private final InputStream in; private final OutputStream os;
        WsPeer(Socket s, InputStream in, OutputStream os) { this.s = s; this.in = in; this.os = os; }

        private int rd() throws IOException { int b = in.read(); if (b < 0) throw new EOFException(); return b; }
        private void fully(byte[] b) throws IOException { int n = 0; while (n < b.length) { int r = in.read(b, n, b.length - n); if (r < 0) throw new EOFException(); n += r; } }

        public String read() throws IOException {
            ByteArrayOutputStream msg = null;
            while (true) {
                int b0 = rd(), b1 = rd();
                int op = b0 & 0x0f; boolean fin = (b0 & 0x80) != 0, masked = (b1 & 0x80) != 0;
                long len = b1 & 0x7f;
                if (len == 126) len = (rd() << 8) | rd();
                else if (len == 127) { len = 0; for (int i = 0; i < 8; i++) len = (len << 8) | rd(); }
                if (len > 1_000_000) throw new IOException("frame too large");
                byte[] mask = new byte[4];
                if (masked) fully(mask);
                byte[] p = new byte[(int) len];
                fully(p);
                if (masked) for (int i = 0; i < p.length; i++) p[i] ^= mask[i & 3];

                if (op == 8) return null;                       // close
                if (op == 9) { frame(10, p); continue; }        // ping -> pong
                if (op == 10) continue;                         // pong
                if (op == 1 || (op == 0 && msg != null)) {
                    if (op == 1) msg = new ByteArrayOutputStream();
                    msg.write(p, 0, p.length);
                    if (fin) return new String(msg.toByteArray(), StandardCharsets.UTF_8);
                }
            }
        }

        public void write(String m) throws IOException { frame(1, m.getBytes(StandardCharsets.UTF_8)); }

        private void frame(int op, byte[] p) throws IOException {
            ByteArrayOutputStream h = new ByteArrayOutputStream();
            h.write(0x80 | op);
            if (p.length < 126) h.write(p.length);
            else if (p.length < 65536) { h.write(126); h.write(p.length >> 8); h.write(p.length & 0xff); }
            else { h.write(127); for (int i = 7; i >= 0; i--) h.write((int) (((long) p.length) >> (8 * i)) & 0xff); }
            synchronized (os) { os.write(h.toByteArray()); os.write(p); os.flush(); }
        }
        public InetAddress remote() { return s.getInetAddress(); }
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n') return new String(b.toByteArray(), StandardCharsets.UTF_8).replace("\r", "");
            if (b.size() > 1_000_000) throw new IOException("line too long");
            b.write(c);
        }
        return b.size() == 0 ? null : new String(b.toByteArray(), StandardCharsets.UTF_8);
    }

    /* ------------------------------------------------------------------ */
    /*  Pairing                                                            */
    /* ------------------------------------------------------------------ */

    private static ServerSocket openServer() throws IOException {
        try {
            ServerSocket s = new ServerSocket();
            s.setReuseAddress(true);
            s.bind(new InetSocketAddress(PREFERRED_PORT));
            return s;
        } catch (IOException busy) {
            return new ServerSocket(0);
        }
    }

    @PluginMethod
    public void startHost(final PluginCall call) {
        final String code = call.getString("code");
        if (code == null || !code.matches("\\d{4}")) { call.reject("Bad code"); return; }
        final int my = reset();

        final ServerSocket ss;
        try { ss = openServer(); } catch (IOException e) { call.reject("Couldn’t open a network port"); return; }
        synchronized (lock) {
            if (my != session) { closeQuietly(ss); return; }
            server = ss;
        }
        mcast.acquire();

        JSObject res = new JSObject();
        res.put("port", ss.getLocalPort());
        String ip = localIp();
        if (ip != null) res.put("url", "http://" + ip + ":" + ss.getLocalPort());
        call.resolve(res); // failures after this point are reported through the "error" event

        io.execute(() -> {
            NsdServiceInfo info = new NsdServiceInfo();
            info.setServiceName("velo-" + code);
            info.setServiceType(SERVICE_TYPE);
            info.setPort(ss.getLocalPort());
            regListener = new NsdManager.RegistrationListener() {
                @Override public void onServiceRegistered(NsdServiceInfo i) {}
                @Override public void onRegistrationFailed(NsdServiceInfo i, int e) {
                    // browsers can still join by address, so don't treat this as fatal
                }
                @Override public void onServiceUnregistered(NsdServiceInfo i) {}
                @Override public void onUnregistrationFailed(NsdServiceInfo i, int e) {}
            };
            try { nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, regListener); } catch (Exception ignored) {}

            final AtomicInteger bad = new AtomicInteger();
            try {
                while (my == session) {
                    handleConn(ss.accept(), code, my, bad, ss);
                }
            } catch (IOException e) {
                if (my == session && !paired) emit("error", "Pairing stopped unexpectedly.");
            }
        });
    }

    /** One incoming connection: raw phone socket, WebSocket from a browser, or a plain page request. */
    private void handleConn(final Socket s, final String code, final int my, final AtomicInteger bad, final ServerSocket ss) {
        io.execute(() -> {
            try {
                s.setSoTimeout(5000);
                InputStream in = new BufferedInputStream(s.getInputStream());
                OutputStream os = s.getOutputStream();
                String first = readLine(in);
                if (first == null) { s.close(); return; }

                Peer p; String hello;
                if (first.startsWith("GET ")) {
                    Map<String, String> h = readHeaders(in);
                    String key = h.get("sec-websocket-key");
                    if (key == null || !"websocket".equalsIgnoreCase(h.get("upgrade"))) {
                        servePage(first, os);
                        s.close();
                        return;
                    }
                    MessageDigest sha = MessageDigest.getInstance("SHA-1");
                    String accept = Base64.encodeToString(sha.digest((key + WS_GUID).getBytes(StandardCharsets.US_ASCII)), Base64.NO_WRAP);
                    os.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                            + accept + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    os.flush();
                    p = new WsPeer(s, in, os);
                    hello = p.read();
                } else {
                    p = new RawPeer(s, in, os);
                    hello = first;
                }

                if (hello == null || !hello.equals("HELLO " + code)) {
                    closeQuietly(s);
                    if (bad.incrementAndGet() >= 3 && my == session) {
                        emit("error", "Too many wrong attempts. Start again.");
                        shutdown();
                    }
                    return;
                }
                s.setSoTimeout(0);
                synchronized (lock) {
                    if (my != session || sock != null) { s.close(); return; }
                    sock = s;
                    peer = p;
                    paired = true;
                }
                stopAdvertising();   // the code is single-use
                closeQuietly(ss);
                emit("peer", null);
                readLoop(p, my);
            } catch (Exception e) {
                closeQuietly(s);
            }
        });
    }

    private static Map<String, String> readHeaders(InputStream in) throws IOException {
        Map<String, String> h = new HashMap<>();
        for (int i = 0; i < 64; i++) {
            String line = readLine(in);
            if (line == null || line.isEmpty()) break;
            int c = line.indexOf(':');
            if (c > 0) h.put(line.substring(0, c).trim().toLowerCase(Locale.ROOT), line.substring(c + 1).trim());
        }
        return h;
    }

    private synchronized byte[] loadPage() throws IOException {
        if (page == null) {
            InputStream is = getContext().getAssets().open("public/index.html");
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] buf = new byte[8192]; int n;
            while ((n = is.read(buf)) > 0) b.write(buf, 0, n);
            is.close();
            page = b.toByteArray();
        }
        return page;
    }

    private void servePage(String requestLine, OutputStream os) throws IOException {
        String[] parts = requestLine.split(" ");
        String path = parts.length > 1 ? parts[1] : "/";
        byte[] body; String status;
        if (path.equals("/") || path.startsWith("/?") || path.equals("/index.html")) {
            try { body = loadPage(); status = "200 OK"; }
            catch (IOException e) { body = "Page unavailable".getBytes(StandardCharsets.UTF_8); status = "500 Internal Server Error"; }
        } else {
            body = "Not found".getBytes(StandardCharsets.UTF_8); status = "404 Not Found";
        }
        os.write(("HTTP/1.1 " + status + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + body.length
                + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        os.write(body);
        os.flush();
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
                RawPeer p = new RawPeer(s, new BufferedInputStream(s.getInputStream()), s.getOutputStream());
                synchronized (lock) {
                    if (my != session || sock != null) { s.close(); return; }
                    sock = s;
                    peer = p;
                }
                p.write("HELLO " + code);
                stopDiscovery();
                readLoop(p, my);
            } catch (IOException e) {
                if (my == session) emit("error", "Found the device but couldn’t connect.");
            }
        });
    }

    /** Relay one JSON message (offer or answer) to the other device. */
    @PluginMethod
    public void signal(final PluginCall call) {
        final String msg = call.getString("msg");
        if (msg == null) { call.reject("No message"); return; }
        io.execute(() -> {
            try {
                Peer p;
                synchronized (lock) { p = peer; }
                // WebView hides LAN IPs behind "<uuid>.local" names. Swap in the real address
                // so the other side doesn't depend on mDNS resolution inside WebRTC.
                String ip = localIp();
                String fixed = ip == null ? msg : MDNS_NAME.matcher(msg).replaceAll(Matcher.quoteReplacement(ip));
                p.write(fixed);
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

    private void readLoop(Peer p, int my) {
        try {
            String line;
            while (my == session && (line = p.read()) != null) {
                // A browser's candidates are also hidden behind .local names; we know its real address.
                InetAddress a = p.remote();
                if (a instanceof Inet4Address) line = MDNS_NAME.matcher(line).replaceAll(Matcher.quoteReplacement(a.getHostAddress()));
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
            peer = null;
            paired = false;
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
                    if (!(a instanceof Inet4Address)) continue;
                    if (!a.isSiteLocalAddress()) { if (fallback == null) fallback = a.getHostAddress(); continue; }
                    String n = ni.getName();
                    // wlan0 = normal Wi-Fi; ap0/swlan0/wlan1 = this phone's own hotspot
                    if (n.startsWith("wlan") || n.startsWith("ap") || n.startsWith("swlan")) return a.getHostAddress();
                    fallback = a.getHostAddress();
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
