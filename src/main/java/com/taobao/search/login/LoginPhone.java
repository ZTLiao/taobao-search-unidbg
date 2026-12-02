package com.taobao.search.login;

import java.util.Arrays;
import java.util.Locale;

/** Explicit dialing code and national number; never guesses a country from a prefix. */
public final class LoginPhone {
    public final String phoneCode;
    public final String countryCode;
    public final String number;

    private LoginPhone(String phoneCode, String countryCode, String number) {
        this.phoneCode = phoneCode;
        this.countryCode = countryCode;
        this.number = number;
    }

    public static LoginPhone parse(String number, String phoneCode) {
        return parse(number, phoneCode, null);
    }

    public static LoginPhone parse(String number, String phoneCode, String countryCode) {
        String code = phoneCode == null ? "86" : phoneCode.trim();
        if (code.startsWith("+")) code = code.substring(1);
        if (!code.matches("[1-9]\\d{0,3}")) throw new IllegalArgumentException("国际区号格式不正确");
        String country = countryCode == null && "86".equals(code) ? "CN"
                : countryCode == null ? "" : countryCode.trim().toUpperCase(Locale.ROOT);
        if (!Arrays.asList(Locale.getISOCountries()).contains(country))
            throw new IllegalArgumentException("请填写两位地区标识 countryCode，例如 GB、US、CN");
        if ("CN".equals(country) != "86".equals(code))
            throw new IllegalArgumentException("CN 必须使用区号 86，海外号码需填写对应地区标识");
        String phone = number == null ? "" : number.trim();
        if (!phone.matches("[0-9]{4,14}") || code.length() + phone.length() > 15)
            throw new IllegalArgumentException("请填写不含国际区号的数字手机号（总长度不超过 15 位）");
        if ("86".equals(code) && !phone.matches("1[3-9]\\d{9}"))
            throw new IllegalArgumentException("中国大陆手机号需为 11 位");
        return new LoginPhone(code, country, phone);
    }

    public String international() { return "+" + phoneCode + number; }
}
