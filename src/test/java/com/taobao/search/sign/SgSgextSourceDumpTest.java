package com.taobao.search.sign;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 只读探针：hook sub_115D60 入口，dump 序列化前的源缓冲。
 *
 * sub_1155CC case 48 调用 sub_115D60(X0=src, W1=len, X2=out, W3=outCap, ...)。
 * 这里只读取 X0/W1 指向的内存并落盘，不 patch native、不替换签名输出。
 */
class SgSgextSourceDumpTest {

    @Test
    void dump() throws Exception {
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", "10.69.0", false);
        com.taobao.search.jni.TaobaoJni.configureDevice(
                "awT8u+pBXpwDAP6DXvILEyAU", "com.taobao.taobao", "10.69.10", "");
        SignContext ctx = new SignContext("awT8u+pBXpwDAP6DXvILEyAU",
                "As_USAa0ZGnY4ZrFau3R05Bwgs7ycDYK4Ap24KXqW9bv", "", "",
                "231200@taobao_android_10.69.10", "openappkey=DEFAULT_AUTH", "27", "", "");
        engine.configure(ctx);
        engine.ensureInitialized();

        Field ef = SecurityGuardEngine.class.getDeclaredField("emulator");
        ef.setAccessible(true);
        com.github.unidbg.AndroidEmulator emu = (com.github.unidbg.AndroidEmulator) ef.get(engine);
        com.github.unidbg.Module module = emu.getMemory().findModule("libsgmainso-6.8.260901.so");
        if (module == null) {
            for (com.github.unidbg.Module m : emu.getMemory().getLoadedModules()) {
                if (m.name != null && (m.name.contains("sgmainso") || m.name.equals("libmain.so"))) {
                    module = m;
                }
            }
        }
        if (module == null) {
            System.out.println("[SG_SRC] SKIP module");
            return;
        }
        SourceHook hook = new SourceHook();
        emu.getBackend().hook_add_new(hook, module.base + 0x115D60L,
                module.base + 0x115D60L, "sub_115D60");

        engine.feedSensorData(100);
        engine.rawCommand(20102, String.valueOf(System.currentTimeMillis()),
                "21646297", 8, "", "", 0);
        String payload = "awT8u+pBXpwDAP6DXvILEyAU&&&21646297&d41d8cd98f00b204e9800998ecf8427e"
                + "&1700000000&mtop.alibaba.havana.login.prelogininfo&1.0&&"
                + "231200@taobao_android_10.69.10&As_USAa0ZGnY4ZrFau3R05Bwgs7ycDYK4Ap24KXqW9bv"
                + "&&&openappkey=DEFAULT_AUTH&27&&&&&&&";
        Map<String, String> r = engine.rawCommand(70102, "21646297", payload,
                false, 0, "mtop.alibaba.havana/login/prelogininfo",
                "pageId=&pageName=x", "", null, null, "src-dump", 0, 0);
        hook.detach();
        System.out.println("[SG_SRC] calls=" + hook.calls + " sgextLen="
                + (r.get("x-sgext") == null ? -1 : r.get("x-sgext").length()));
    }

    private static final class SourceHook implements CodeHook {
        private final List<UnHook> unhooks = new ArrayList<UnHook>();
        private int calls;

        @Override public void onAttach(UnHook unHook) { unhooks.add(unHook); }
        @Override public void detach() {
            for (UnHook h : unhooks) h.unhook();
            unhooks.clear();
        }

        @Override public void hook(Backend backend, long address, int size, Object userData) {
            calls++;
            long src = reg(backend, 0);
            long len = reg(backend, 1) & 0xffffffffL;
            if (src < 0x10000L || len <= 0 || len > 0x200000L) return;
            try {
                byte[] b = backend.mem_read(src, (int) len);
                Files.write(Paths.get("target/sgext-source-" + calls + ".bin"), b);
                System.out.printf("[SG_SRC] call=%d src=0x%x len=%d head=%s%n",
                        calls, src, len, hex(java.util.Arrays.copyOf(b, Math.min(24, b.length))));
                scanRecords(b);
            } catch (Throwable t) {
                System.out.println("[SG_SRC] dump failed call=" + calls + " " + t);
            }
        }

        private static void scanRecords(byte[] b) {
            for (int i = 0; i + 5 <= b.length; i++) {
                if ((b[i] & 0xff) == 0x1e && (b[i + 1] & 0xff) == 0x6e
                        && (b[i + 4] & 0xff) == 0x7c) {
                    System.out.printf("[SG_SRC] record at=0x%x type=%02x id=%02x%n",
                            i, b[i + 2] & 0xff, b[i + 3] & 0xff);
                }
            }
        }

        private static long reg(Backend backend, int i) {
            try { return backend.reg_read(199 + i).longValue(); }
            catch (Throwable t) { return 0L; }
        }

        private static String hex(byte[] b) {
            StringBuilder sb = new StringBuilder();
            for (byte x : b) sb.append(String.format("%02x ", x & 0xff));
            return sb.toString().trim();
        }
    }
}
