package com.taobao.search.sign;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import com.github.unidbg.linux.android.dvm.wrapper.DvmLong;
import com.taobao.search.jni.TaobaoJni;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/** Local-only contract probe. Does not initialize UMID networking or send MTOP/SMS. */
class SgCommandContractTest {
    @Test
    void inspectCommandContractsAndSignRepeatability() throws Exception {
        System.setProperty("sg.thread.dispatcher", "false");
        System.setProperty("sg.rootfs", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext context = new SignContext("fxb0kSUSKy5kr+f4p1pWvrnC",
                "local-contract-device", "", "", "231200@taobao_android_10.69.10",
                "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").withRequestId("local-contract");
        TaobaoJni.configureDevice(context.getUtdid(), "com.taobao.taobao", "10.69.10", "");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                "21646297", "10.69.10", false);
        try {
            engine.configure(context);
            AndroidEmulator emulator = field(engine, "emulator", AndroidEmulator.class);
            emulator.setTimeout(5_000_000L);
            java.util.concurrent.ScheduledExecutorService deadline =
                    java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
            deadline.schedule(() -> emulator.getBackend().emu_stop(), 20, java.util.concurrent.TimeUnit.SECONDS);
            VM vm = field(engine, "vm", VM.class);
            try {
            engine.ensureInitialized();
            report("70201", command(engine, 70201,
                    new StringObject(vm, "mwua"), new StringObject(vm, "sgcipher")));
            Map<String, String> before = sign(engine, context);
            Map<String, String> repeat = sign(engine, context);
            assertFalse(before.isEmpty(), "70102 should return factors, not silently pass an empty result");
            assertNotNull(before.get("x-sign"));
            compare("repeat", before, repeat);
            report("70101", command(engine, 70101, new StringObject(vm, ""), DvmInteger.valueOf(vm, 0)));
            report("70103", command(engine, 70103, DvmInteger.valueOf(vm, 0)));
            Map<String, String> after = sign(engine, context);
            compare("unified-init", repeat, after);
            DvmClass one = vm.resolveClass("com/alibaba/one/android/sdk/OneMain");
            report("play-factor", one.callStaticJniMethodObject(emulator,
                    "playNative(IIILjava/lang/Object;)Ljava/lang/Object;", 0, 0, 0x3aa7167,
                    DvmInteger.valueOf(vm, 136803)));
            report("play-null", one.callStaticJniMethodObject(emulator,
                    "playNative(IIILjava/lang/Object;)Ljava/lang/Object;", 0, 0, 0x20a5a9c, null));
            compare("after-play", after, sign(engine, context));
            } finally {
                deadline.shutdownNow();
            }
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    /** 按真机 gadget 已验证的参数契约实测 70201/70202：create + invoke AVMP。 */
    @Test
    void avmp70201And70202Contract() throws Exception {
        System.setProperty("sg.thread.dispatcher", "false");
        System.setProperty("sg.rootfs", "false");
        SecurityGuardEngine.resetForProbe();
        SignContext context = new SignContext("fxb0kSUSKy5kr+f4p1pWvrnC",
                "local-contract-device", "", "", "231200@taobao_android_10.69.10",
                "openappkey=DEFAULT_AUTH", "27", "", "")
                .withUmt("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").withRequestId("avmp-contract");
        TaobaoJni.configureDevice(context.getUtdid(), "com.taobao.taobao", "10.69.10", "");
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(SgPaths.soPath(),
                SgPaths.officialApk(), SgPaths.mainZipPath(), SgPaths.totemPath(),
                "21646297", "10.69.10", false);
        try {
            engine.configure(context);
            AndroidEmulator emulator = field(engine, "emulator", AndroidEmulator.class);
            emulator.setTimeout(5_000_000L);
            VM vm = field(engine, "vm", VM.class);
            java.util.concurrent.ScheduledExecutorService deadline =
                    java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
            deadline.schedule(() -> emulator.getBackend().emu_stop(), 25, java.util.concurrent.TimeUnit.SECONDS);
            try {
                engine.ensureInitialized();
                probeAvmp(engine, vm, 70201, 70202);
                probeAvmp(engine, vm, 12501, 12504);
            } finally {
                deadline.shutdownNow();
            }
        } finally {
            SecurityGuardEngine.resetForProbe();
        }
    }

    private static void probeAvmp(SecurityGuardEngine engine, VM vm, int createCmd, int invokeCmd)
            throws Exception {
        DvmObject<?> created = command(engine, createCmd,
                new StringObject(vm, "mwua"), new StringObject(vm, "sgcipher"));
        Object value = created == null ? null : created.getValue();
        System.out.println("[SG_AVMP_CONTRACT] " + createCmd + " result=" + describe(created));
        if (!(value instanceof Number)) {
            System.out.println("[SG_AVMP_CONTRACT] " + invokeCmd + " SKIP no numeric vmId");
            return;
        }
        long vmId = ((Number) value).longValue();
        byte[] data = "{\"probe\":true}".getBytes(StandardCharsets.UTF_8);
        DvmObject<?>[] inner = new DvmObject<?>[6];
        inner[0] = DvmInteger.valueOf(vm, 0);
        inner[1] = new ByteArray(vm, data);
        inner[2] = DvmInteger.valueOf(vm, data.length);
        inner[3] = new StringObject(vm, "");
        DvmObject<?> invoked = command(engine, invokeCmd,
                DvmLong.valueOf(vm, vmId), new StringObject(vm, "sign"),
                vm.resolveClass("[B"), new ArrayObject(inner));
        System.out.println("[SG_AVMP_CONTRACT] " + invokeCmd + " result=" + describe(invoked));
        Object out = invoked == null ? null : invoked.getValue();
        if (out instanceof byte[]) {
            byte[] b = (byte[]) out;
            System.out.println("[SG_AVMP_CONTRACT] " + invokeCmd + " bytes=" + b.length
                    + " sha256=" + digestBytes(b));
        } else if (out != null) {
            System.out.println("[SG_AVMP_CONTRACT] " + invokeCmd + " textLen="
                    + String.valueOf(out).length());
        }
    }

    private static void printThrowable(VM vm) throws Exception {
        Field field = com.github.unidbg.linux.android.dvm.BaseVM.class.getDeclaredField("throwable");
        field.setAccessible(true);
        Object thrown = field.get(vm);
        if (thrown == null) {
            System.out.println("[SG_AVMP_CONTRACT] throwable=none");
            return;
        }
        Object value = thrown instanceof DvmObject ? ((DvmObject<?>) thrown).getValue() : thrown;
        String message = value instanceof Throwable ? ((Throwable) value).getMessage() : null;
        System.out.println("[SG_AVMP_CONTRACT] throwable=" + value.getClass().getName()
                + " message=" + message);
    }

    private static String describe(DvmObject<?> object) {
        if (object == null) return "null";
        Object value = object.getValue();
        String type = value == null ? "null" : value.getClass().getSimpleName();
        return object.getObjectType().getName() + "/" + type
                + (value instanceof Number ? "=" + value : "");
    }

    private static String digestBytes(byte[] bytes) throws Exception {
        byte[] sha = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : sha) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private static Map<String, String> sign(SecurityGuardEngine engine, SignContext context) {
        return engine.sign("mtop.com.taobao.mloginService.prelogininfo", "1.0",
                "{\"probe\":true}", "local-contract", 1796366423L, context);
    }

    private static DvmObject<?> command(SecurityGuardEngine engine, int id, DvmObject<?>... args)
            throws Exception {
        Method method = SecurityGuardEngine.class.getDeclaredMethod("doCommand", int.class, ArrayObject.class);
        method.setAccessible(true);
        return (DvmObject<?>) method.invoke(engine, id, new ArrayObject(args));
    }

    private static <T> T field(Object owner, String name, Class<T> type) throws Exception {
        Field field = owner.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return type.cast(field.get(owner));
    }

    private static void report(String label, DvmObject<?> result) {
        Object value = result == null ? null : result.getValue();
        System.out.println("[SG_CONTRACT] " + label + " dvm="
                + (result == null ? "null" : result.getObjectType().getName())
                + " valueType=" + (value == null ? "null" : value.getClass().getName())
                + " scalar=" + (value instanceof Number || value instanceof Boolean ? value : "redacted"));
    }

    private static void compare(String label, Map<String, String> left, Map<String, String> right)
            throws Exception {
        for (String key : new String[]{"x-sign", "x-sgext", "x-mini-wua", "x-umt"}) {
            String a = left.get(key), b = right.get(key);
            System.out.println("[SG_CONTRACT] " + label + " " + key + " equal="
                    + java.util.Objects.equals(a, b) + " len=" + (b == null ? -1 : b.length())
                    + " sha256=" + digest(b));
        }
    }

    private static String digest(String value) throws Exception {
        if (value == null) return "absent";
        byte[] bytes = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) out.append(String.format("%02x", b & 0xff));
        return out.toString();
    }
}
