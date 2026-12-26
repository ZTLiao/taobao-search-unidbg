package com.taobao.search.sign;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public class PureLongWua20102Probe {
    public static void main(String[] args) throws Exception {
        String profilePath = "config/pure-server-device.json";
        JSONObject profile = JSON.parseObject(new String(Files.readAllBytes(Paths.get(profilePath)), StandardCharsets.UTF_8));
        System.setProperty("sg.jni.missing", "true");
        System.setProperty("sg.thread.dispatcher", "true");
        System.setProperty("unidbg.so-path", "target/sg/libsgmainso-6.8.260901.so");
        System.setProperty("sg.token.getter.hook", "true");
        System.setProperty("sg.umid.adopt-ck", "false");
        System.setProperty("sg.device.profile", profilePath);
        System.setProperty("sg.buildprop", "config/pure-server-build.prop");
        System.setProperty("sg.real.props", "config/pure-server-build.prop");
        SecurityGuardEngine.resetForProbe();
        SecurityGuardEngine engine = SecurityGuardEngine.getInstance(
                SgPaths.soPath(), SgPaths.officialApk(), SgPaths.mainZipPath(),
                SgPaths.totemPath(), "21646297", profile.getString("appVersion"), false);
        int[][] combos = {{4,0},{8,4},{8,0},{4,4},{25,2},{2052,4}};
        for (int[] c : combos) {
            String s = engine.securityBodyData(null, null, "", c[0], c[1]);
            System.out.println("[20102] style=" + c[0] + " env=" + c[1] + " len=" + (s==null?-1:s.length()) + " head=" + (s==null?"":s.substring(0, Math.min(60,s.length()))));
        }
    }
}
