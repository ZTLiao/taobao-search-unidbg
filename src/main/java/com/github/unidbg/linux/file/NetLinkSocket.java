package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.sun.jna.Pointer;

import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * 覆盖 unidbg 自带的 NetLinkSocket：原实现只处理 type=22 + flags=513，
 * SG 的 RTM_GETLINK 查询会落到 UnsupportedOperationException，导致 UMID 采集线程中断。
 * 这里返回最小但合法的 RTM_NEWLINK，并容忍常见 DUMP/ACK flags。
 */
public class NetLinkSocket extends SocketIO {

    private final Emulator<?> emulator;
    private short netlinkType;
    private short netlinkFlags;
    private int netlinkSeq;
    private boolean consumed;

    public NetLinkSocket(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    @Override
    public int write(byte[] data) {
        ByteBuffer in = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int size = in.getInt();
        ByteBuffer payload = ByteBuffer.wrap(data, 4, Math.max(0, size - 4)).order(ByteOrder.LITTLE_ENDIAN);
        if (payload.remaining() >= 8) {
            netlinkType = payload.getShort();
            netlinkFlags = payload.getShort();
            netlinkSeq = payload.getInt();
        }
        consumed = false;
        return data.length;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        if (netlinkType != 22 || consumed) return -1;
        consumed = true;
        try {
            byte[] message = buildLinkDump();
            int len = Math.min(count, message.length);
            buffer.write(0, message, 0, len);
            return len;
        } catch (Throwable t) {
            return -1;
        }
    }

    private byte[] buildLinkDump() throws SocketException {
        List<NetworkIF> interfaces = getNetworkIFs(emulator);
        NetworkIF network = interfaces.isEmpty() ? null : interfaces.get(0);
        String ifName = network == null || network.ifName == null ? "wlan0" : network.ifName;
        int index = network == null ? 1 : network.index;

        ByteBuffer body = ByteBuffer.allocate(512).order(ByteOrder.LITTLE_ENDIAN);
        body.putInt(0);                 // nlmsg_len，稍后回填
        body.putShort((short) 16);      // RTM_NEWLINK
        body.putShort((short) 0);       // flags
        body.putInt(netlinkSeq);
        body.putInt(emulator.getPid());
        body.put((byte) 0);             // ifi_family = AF_UNSPEC
        body.put((byte) 0);
        body.putShort((short) 1);       // ARPHRD_ETHER
        body.putInt(index);
        body.putInt(IFF_UP | IFF_RUNNING | IFF_MULTICAST);
        body.putInt(0);

        // IFLA_ADDRESS(1)：SG 通过 netlink 的 RTM_NEWLINK 取 MAC；缺这个属性时
        // sgext 的 id=00 网络记录不会生成，只有接口名是不够的。
        byte[] mac = com.taobao.search.jni.TaobaoJni.macAddress();
        body.putShort((short) (4 + mac.length));
        body.putShort((short) 1);       // IFLA_ADDRESS
        body.put(mac);
        while ((body.position() & 3) != 0) body.put((byte) 0);

        byte[] name = ifName.getBytes(StandardCharsets.UTF_8);
        int attrLen = 4 + name.length + 1;
        body.putShort((short) attrLen); // IFLA_IFNAME
        body.putShort((short) 3);
        body.put(name);
        body.put((byte) 0);
        while ((body.position() & 3) != 0) body.put((byte) 0);

        int len = body.position();
        body.putInt(0, len);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(body.array(), 0, len);
        return out.toByteArray();
    }

    @Override protected int getTcpNoDelay() { return 1; }
    @Override protected void setTcpNoDelay(int value) { }
    @Override protected void setReuseAddress(int value) { }
    @Override protected void setKeepAlive(int value) { }
    @Override protected void setSendBufferSize(int value) { }
    @Override protected void setReceiveBufferSize(int value) { }
    @Override protected InetSocketAddress getLocalSocketAddress() { return null; }
    @Override protected int connect_ipv6(Pointer addr, int addrlen) { return 0; }
    @Override protected int connect_ipv4(Pointer addr, int addrlen) { return 0; }
    @Override public void close() { }
}
