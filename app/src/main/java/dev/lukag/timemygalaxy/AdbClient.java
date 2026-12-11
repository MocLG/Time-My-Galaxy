package dev.lukag.timemygalaxy;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.zip.CRC32;

/**
 * Just enough of the ADB wire protocol to run a shell command over the local
 * port: CNXN, the AUTH handshake, OPEN "shell:", then WRTE/OKAY until CLSE.
 * One stream at a time, which is all the app ever asks for.
 */
final class AdbClient implements Closeable {

    private static final int CNXN = 0x4e584e43;
    private static final int AUTH = 0x48545541;
    private static final int OPEN = 0x4e45504f;
    private static final int OKAY = 0x59414b4f;
    private static final int WRTE = 0x45545257;
    private static final int CLSE = 0x45534c43;
    private static final int AUTH_TOKEN = 1;
    private static final int AUTH_SIGNATURE = 2;
    private static final int AUTH_RSAPUBLICKEY = 3;
    private static final int MAX_DATA = 1024 * 1024;
    /** A_VERSION_SKIP_CHECKSUM: what adb advertises, so the zero checksum is fine. */
    private static final int VERSION = 0x01000001;

    private final Socket socket;
    private final DataInputStream in;
    private final OutputStream out;
    private final byte[] header = new byte[24];
    private int headerLen;
    /** Header already parsed, waiting for its payload bytes across timeouts. */
    private Packet pending;
    private int pendingGot;
    private int nextLocal = 1;

    private AdbClient(Socket socket) throws IOException {
        this.socket = socket;
        this.in = new DataInputStream(socket.getInputStream());
        this.out = socket.getOutputStream();
    }

    static AdbClient connect(String host, int port, AdbKey key, int timeoutMs)
            throws IOException {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            socket.setSoTimeout(timeoutMs);
            socket.setTcpNoDelay(true);
        } catch (IOException e) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
        AdbClient client = new AdbClient(socket);
        try {
            client.authenticate(key);
        } catch (IOException e) {
            client.close();
            throw e;
        } catch (Exception e) {
            client.close();
            throw new IOException("adb auth: " + message(e), e);
        }
        return client;
    }

    private void authenticate(AdbKey key) throws Exception {
        send(CNXN, VERSION, MAX_DATA,
                "host::features=shell_v2,cmd,stat_v2\0".getBytes(StandardCharsets.UTF_8));
        for (int i = 0; i < 8; i++) {
            Packet packet = read();
            if (packet.command == CNXN) {
                return;
            }
            if (packet.command != AUTH) {
                throw new IOException("adb: wanted CNXN or AUTH, got " + hex(packet.command));
            }
            if (packet.arg0 == AUTH_TOKEN) {
                send(AUTH, AUTH_SIGNATURE, 0, key.sign(packet.data));
            } else if (packet.arg0 == AUTH_RSAPUBLICKEY) {
                byte[] blob = key.publicBlob();
                byte[] payload = new byte[blob.length + 1];
                System.arraycopy(blob, 0, payload, 0, blob.length);
                send(AUTH, AUTH_RSAPUBLICKEY, 0, payload);
            } else {
                throw new IOException("adb: unknown AUTH type " + packet.arg0);
            }
        }
        throw new IOException("adb: authentication did not complete");
    }

    /** Runs one command through "shell:" and returns merged stdout and stderr. */
    synchronized String exec(String command, long timeoutMs) throws IOException {
        int local = nextLocal++;
        send(OPEN, local, 0,
                ("shell:" + command + "\0").getBytes(StandardCharsets.UTF_8));
        int remote = -1;
        StringBuilder output = new StringBuilder();
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (true) {
            long left = deadline - System.currentTimeMillis();
            if (left <= 0) {
                throw new IOException("adb: command timed out after " + timeoutMs / 1000 + "s");
            }
            socket.setSoTimeout((int) Math.min(left, 5000));
            Packet packet;
            try {
                packet = read();
            } catch (SocketTimeoutException e) {
                continue;
            }
            // Device-to-host packets carry the device's stream id in arg0 and
            // ours in arg1, the opposite of the host-to-device direction. The
            // host's old check on arg0 dropped every reply, so a command that
            // authenticated fine still timed out with no output at all.
            if (packet.arg1 != local) {
                continue;
            }
            if (packet.command == OKAY) {
                if (remote < 0) {
                    remote = packet.arg0;
                }
            } else if (packet.command == WRTE) {
                output.append(new String(packet.data, StandardCharsets.UTF_8));
                send(OKAY, remote < 0 ? packet.arg0 : remote, local, new byte[0]);
            } else if (packet.command == CLSE) {
                return output.toString();
            }
        }
    }

    private synchronized void send(int command, int arg0, int arg1, byte[] data)
            throws IOException {
        CRC32 crc = new CRC32();
        crc.update(data, 0, data.length);
        ByteBuffer buffer = ByteBuffer.allocate(24 + data.length)
                .order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(command).putInt(arg0).putInt(arg1).putInt(data.length)
                .putInt((int) crc.getValue()).putInt(command ^ 0xffffffff);
        buffer.put(data);
        out.write(buffer.array());
        out.flush();
    }

    /**
     * Reads one packet, never dropping bytes it already consumed: a socket
     * timeout in the middle of a header or a payload would otherwise leave the
     * stream misaligned, and every later packet would fail its magic check.
     * adbd stays silent while a command runs — or while the device is stalled
     * under the exploit — so the timeout does fire. The header is kept in
     * {@code headerLen} and a parsed header with its partly read payload in
     * {@code pending}, so a retry after {@link SocketTimeoutException} resumes
     * exactly where it stopped.
     */
    private Packet read() throws IOException {
        if (pending == null) {
            while (headerLen < header.length) {
                int n = in.read(header, headerLen, header.length - headerLen);
                if (n < 0) {
                    throw new IOException("adb: connection closed");
                }
                headerLen += n;
            }
            headerLen = 0;
            ByteBuffer buffer = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
            Packet packet = new Packet();
            packet.command = buffer.getInt();
            packet.arg0 = buffer.getInt();
            packet.arg1 = buffer.getInt();
            int length = buffer.getInt();
            buffer.getInt(); // payload crc, not verified
            int magic = buffer.getInt();
            if ((packet.command ^ 0xffffffff) != magic) {
                throw new IOException("adb: bad packet magic");
            }
            if (length < 0 || length > MAX_DATA * 2) {
                throw new IOException("adb: bad payload length " + length);
            }
            packet.data = new byte[length];
            pending = packet;
            pendingGot = 0;
        }
        Packet packet = pending;
        while (pendingGot < packet.data.length) {
            int n = in.read(packet.data, pendingGot, packet.data.length - pendingGot);
            if (n < 0) {
                throw new IOException("adb: connection closed");
            }
            pendingGot += n;
        }
        pending = null;
        pendingGot = 0;
        return packet;
    }

    @Override
    public void close() {
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    private static final class Packet {
        int command;
        int arg0;
        int arg1;
        byte[] data;
    }

    private static String hex(int value) {
        return "0x" + Integer.toHexString(value);
    }

    private static String message(Throwable t) {
        String text = t.getMessage();
        return text == null || text.isEmpty() ? t.getClass().getSimpleName() : text;
    }
}
