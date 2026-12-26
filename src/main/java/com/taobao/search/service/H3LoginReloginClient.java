package com.taobao.search.service;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * 纯服务端 H3 登录重登桥接：复用已验签通过的 H3 登录链
 * （tools/pure_server_login_test.py → tools/pure_server_smslogin_confirm.py）。
 *
 * 关键约束：
 *   - PURE_FRESH=0：绝不更换当前纯服务端设备画像，保证与 Spring/图搜同源。
 *   - SG_ROOTFS=true：挂载在线 repTg/dt 换取的 1620B SG_INNER_DATA_AVMP 资产，
 *     由 native AVMP 产 209B x-mini-wua，不走 70102 第 8 参透传。
 *   - 不缓存、不绕过官方验证码/拼图挑战；仅把用户提交的验证码经官方链路提交。
 */
@Component
public class H3LoginReloginClient {

    private static final Logger log = LoggerFactory.getLogger(H3LoginReloginClient.class);

    @Value("${login.h3.sms-send-script:tools/pure_server_login_test.py}")
    private String smsSendScript;

    @Value("${login.h3.confirm-script:tools/pure_server_smslogin_confirm.py}")
    private String confirmScript;

    @Value("${login.h3.timeout-seconds:360}")
    private int timeoutSeconds;

    private volatile String lastSmsSid;
    private volatile String lastPhone;

    public static class Result {
        public boolean success;
        public String ret = "";
        public String smsSid = "";
        public String status = "";
        public String cookieHeader = "";
        public String sid = "";
        public String uid = "";
        public String autoLoginToken = "";
        public String expires = "";
        public String error = "";
        public String output = "";
    }

    public boolean hasChallenge() {
        return lastSmsSid != null && !lastSmsSid.isEmpty();
    }

    public String challengeSid() {
        return lastSmsSid == null ? "" : lastSmsSid;
    }

    public void clearChallenge() {
        lastSmsSid = null;
        lastPhone = null;
    }

    /** 通过纯服务端 H3 链向缓存手机号重发短信验证码。 */
    public Result sendCode(String phone) {
        String tag = "spring_relogin_send_" + System.currentTimeMillis();
        String[] cmd = {"python", smsSendScript, phone, tag};
        Result r = run(cmd, tag, "H3 重登发码");
        if (r.success) {
            lastPhone = phone;
            lastSmsSid = r.smsSid;
            log.info("[H3-RELOGIN] 发码成功 phone={} smsSid={} tag={}", phone, r.smsSid, tag);
        } else {
            log.warn("[H3-RELOGIN] 发码未通过 phone={} ret={} error={}", phone, r.ret, r.error);
        }
        return r;
    }

    /** 用用户提交的短信验证码经 H3 链完成 smslogin，并从响应体提取登录 Cookie。 */
    public Result confirm(String phone, String code, String smsSid) {
        String tag = "spring_relogin_confirm_" + System.currentTimeMillis();
        String[] cmd = {"python", confirmScript, phone, code, smsSid, tag};
        Result r = run(cmd, tag, "H3 重登提交验证码");
        if (r.success) {
            r.cookieHeader = extractCookies(tag);
            if (r.cookieHeader.isEmpty()) {
                r.success = false;
                r.error = "smslogin 响应中未提取到完整登录 Cookie";
            } else {
                extractIdentity(tag, r);
                clearChallenge();
                log.info("[H3-RELOGIN] 验证码登录成功 phone={} cookieKeys={} uid={}",
                        phone, r.cookieHeader.split("; ").length, r.uid);
            }
        }
        return r;
    }

    private Result run(String[] cmd, String tag, String label) {
        Result r = new Result();
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.directory(Paths.get("").toAbsolutePath().toFile());
            Map<String, String> env = pb.environment();
            // 与当前纯服务端设备画像、1620B AVMP 资产严格同源
            env.put("PURE_FRESH", "0");
            env.put("PURE_SELF_LONG_WUA", "0");
            env.put("PURE_LONG_WUA_STATE", "");
            env.put("SG_ROOTFS", "true");
            env.put("SG_ROOTFS_DIR", "target/rootfs/default");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String output;
            try (InputStream in = p.getInputStream()) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
                output = new String(bos.toByteArray(), StandardCharsets.UTF_8);
            }
            r.output = output;
            boolean finished = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                r.error = label + " 超过 " + timeoutSeconds + "s";
                return r;
            }
            try {
                Files.write(Paths.get("target/h3-verify-" + tag + ".stdout.log"),
                        output.getBytes(StandardCharsets.UTF_8));
            } catch (Exception ignored) { }
            Path vp = Paths.get("target/h3-verify-" + tag + ".json");
            if (!Files.isRegularFile(vp)) {
                r.error = label + " 未产生回执 rc=" + p.exitValue()
                        + " output=" + output.substring(0, Math.min(600, output.length()));
                return r;
            }
            JSONObject v = JSON.parseObject(new String(Files.readAllBytes(vp), StandardCharsets.UTF_8));
            r.status = v.getString("status") == null ? "" : v.getString("status");
            r.ret = v.getString("ret") == null ? "" : v.getString("ret");
            r.smsSid = v.getString("smsSid") == null ? "" : v.getString("smsSid");
            r.success = "SUCCESS".equalsIgnoreCase(r.ret);
            if (!r.success) {
                r.error = label + " 网关返回 " + r.ret;
            }
            return r;
        } catch (IOException e) {
            r.error = label + " 执行异常: " + e.toString();
            return r;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            r.error = label + " 被中断";
            return r;
        }
    }

    private static String extractCookies(String tag) {
        Path bp = Paths.get("target/h3-verify-" + tag + "-body.json");
        if (!Files.isRegularFile(bp)) return "";
        try {
            byte[] raw = Files.readAllBytes(bp);
            if (raw.length >= 2 && (raw[0] & 0xff) == 0x1f && (raw[1] & 0xff) == 0x8b) {
                raw = new java.util.zip.GZIPInputStream(new java.io.ByteArrayInputStream(raw)).readAllBytes();
            }
            JSONObject v = JSON.parseObject(new String(raw, StandardCharsets.UTF_8));
            JSONObject data = v.getJSONObject("data");
            JSONObject rv = data == null ? null : data.getJSONObject("returnValue");
            JSONObject inner = rv == null ? null : rv.get("data") instanceof JSONObject
                    ? rv.getJSONObject("data") : null;
            if (inner == null && rv != null && rv.get("data") instanceof String) {
                try { inner = JSON.parseObject(rv.getString("data")); } catch (Exception ignored) { }
            }
            if (inner == null) return "";
            JSONArray cookies = inner.getJSONArray("cookies");
            if (cookies == null) return "";
            Map<String, String> pairs = new LinkedHashMap<String, String>();
            for (int i = 0; i < cookies.size(); i++) {
                String c = cookies.getString(i);
                if (c == null) continue;
                String[] parts = c.split(";");
                String domain = parts.length > 1 ? parts[1] : "";
                if (domain.contains("1970") || (!domain.contains("Domain=.taobao.com")
                        && !domain.contains("Domain=.m.taobao.com"))) continue;
                String kv = parts[0].trim();
                int eq = kv.indexOf('=');
                if (eq <= 0 || kv.substring(eq + 1).isEmpty()) continue;
                pairs.put(kv.substring(0, eq).trim(), kv);
            }
            List<String> out = new ArrayList<String>(pairs.values());
            return String.join("; ", out);
        } catch (Exception e) {
            log.warn("解析 H3 登录 Cookie 失败 tag={}: {}", tag, e.toString());
            return "";
        }
    }

    private static void extractIdentity(String tag, Result r) {
        Path bp = Paths.get("target/h3-verify-" + tag + "-body.json");
        if (!Files.isRegularFile(bp)) return;
        try {
            byte[] raw = Files.readAllBytes(bp);
            if (raw.length >= 2 && (raw[0] & 0xff) == 0x1f && (raw[1] & 0xff) == 0x8b) {
                raw = new java.util.zip.GZIPInputStream(new java.io.ByteArrayInputStream(raw)).readAllBytes();
            }
            JSONObject v = JSON.parseObject(new String(raw, StandardCharsets.UTF_8));
            JSONObject data = v.getJSONObject("data");
            JSONObject rv = data == null ? null : data.getJSONObject("returnValue");
            if (rv == null) return;
            JSONObject sessionData = rv.getJSONObject("sessionData");
            if (sessionData != null) {
                r.sid = sessionData.getString("sid") == null ? "" : sessionData.getString("sid");
                r.uid = sessionData.getString("userId") == null ? "" : sessionData.getString("userId");
                if (sessionData.get("autoLoginToken") != null) {
                    r.autoLoginToken = sessionData.getString("autoLoginToken");
                }
                if (sessionData.get("expires") != null) {
                    r.expires = String.valueOf(sessionData.get("expires"));
                }
            }
        } catch (Exception ignored) { }
    }
}
