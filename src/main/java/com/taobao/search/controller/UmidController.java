package com.taobao.search.controller;

import com.taobao.search.service.HumanBehaviorSimulator;
import com.taobao.search.sign.UmidTokenSimulator;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * UMID 模拟器观测/控制接口。
 *
 * 对应真机链路：initUMID 成功回调 -> tb/inx.m(instanceId,"umt",token) -> XState。
 * /reinit 模拟 App 冷启动重新初始化；/clear 模拟清除淘宝数据。
 */
@RestController
public class UmidController {

    @Autowired
    private UmidTokenSimulator umid;

    @Autowired
    private HumanBehaviorSimulator human;

    @GetMapping("/api/umid/status")
    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("simulator", umid.status());
        m.put("sessionUmtLen", human.sessionUmt().length());
        m.put("xstateUmtLen", len(umid.fromXState(null)));
        return m;
    }

    @PostMapping("/api/umid/reinit")
    public Map<String, Object> reinit() {
        human.reinitUmid();
        return status();
    }

    @PostMapping("/api/umid/clear")
    public Map<String, Object> clear() {
        human.clearUmid();
        return status();
    }

    private static int len(String s) {
        return s == null ? 0 : s.length();
    }
}
