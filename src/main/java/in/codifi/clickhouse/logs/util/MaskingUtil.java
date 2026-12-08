package in.codifi.clickhouse.logs.util;

import java.util.Map;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import in.codifi.clickhouse.logs.masking.MaskingConfig;

public class MaskingUtil {

    private static final Logger log = LoggerFactory.getLogger(MaskingUtil.class);

    private static final String PAN_MASK    = "M:3:1";
    private static final String AADHAR_MASK = "M:0:4";
    private static final String MOBILE_MASK = "M:2:2";
    private static final String EMAIL_MASK  = "M:2:3";

    public static String maskJson(String jsonStr) {
        if (jsonStr == null || jsonStr.isEmpty()) {
            return jsonStr;
        }
        try {
            JSONParser parser = new JSONParser();
            Object parsed = parser.parse(jsonStr);
            Object masked = process(parsed);
            return masked.toString();
        } catch (Exception e) {
            return jsonStr;
        }
    }

    @SuppressWarnings("unchecked")
    private static Object process(Object obj) {
        if (obj instanceof JSONObject) {
            JSONObject json = (JSONObject) obj;
            for (Object keyObj : json.keySet()) {
                String key = keyObj.toString();
                Object value = json.get(key);
                if (value instanceof JSONObject || value instanceof JSONArray) {
                    json.put(key, process(value));
                } else if (value != null) {
                    String masked = maskValue(key, value.toString());
                    json.put(key, masked);
                }
            }
            return json;
        } else if (obj instanceof JSONArray) {
            JSONArray array = (JSONArray) obj;
            for (int i = 0; i < array.size(); i++) {
                array.set(i, process(array.get(i)));
            }
            return array;
        }
        return obj;
    }

    private static String maskValue(String key, String value) {
        String config = getMaskConfig(key);
        if (config == null)
            return value;
        String[] parts = config.split(":");
        int first = Integer.parseInt(parts[1]);
        int last  = Integer.parseInt(parts[2]);
        return applyMask(value, first, last);
    }

    private static String getMaskConfig(String key) {
        switch (key.toLowerCase()) {
            case "pan_no":  return PAN_MASK;
            case "aadhar":  return AADHAR_MASK;
            case "mobile":  return MOBILE_MASK;
            case "email":   return EMAIL_MASK;
            default:        return null;
        }
    }

    private static String applyMask(String value, int first, int last) {
        if (value == null)
            return null;
        int len = value.length();
        if (len <= (first + last))
            return value;
        String start = value.substring(0, first);
        String end   = value.substring(len - last);
        StringBuilder stars = new StringBuilder();
        for (int i = 0; i < len - (first + last); i++) {
            stars.append("*");
        }
        return start + stars + end;
    }

    // =================================================================
    // 2.3.1 configurable masking (MaskingConfig). The legacy maskJson(String) above is unchanged
    // and still used by loggers built without a MaskingConfig.
    // =================================================================

    private static final String FIXED_MASK = "****";

    /**
     * Masks a JSON body with the given rules. Walks objects/arrays at any depth; scalar elements of
     * an array under a masked key get that key's rule. Returns the input unchanged when the config
     * is null/disabled, the body is not a JSON object/array, or nothing matched. Never throws.
     */
    public static String maskJson(String jsonStr, MaskingConfig cfg) {
        if (jsonStr == null || jsonStr.isEmpty() || cfg == null || !cfg.isEnabled()) {
            return jsonStr;
        }
        try {
            Object parsed = new JSONParser().parse(jsonStr);
            if (!(parsed instanceof JSONObject) && !(parsed instanceof JSONArray)) {
                log.debug("Body is not a JSON object/array; left unmasked");
                return jsonStr;
            }
            boolean[] changed = {false};
            walk(parsed, cfg, null, changed);
            return changed[0] ? parsed.toString() : jsonStr;
        } catch (ParseException e) {
            log.debug("Body is not JSON; left unmasked");
            return jsonStr;
        } catch (Throwable t) {
            log.debug("Masking skipped ({})", t.getClass().getSimpleName());
            return jsonStr;
        }
    }

    /** @param inherited key of the enclosing array (its scalar elements are checked against that key), or null */
    @SuppressWarnings("unchecked")
    private static void walk(Object node, MaskingConfig cfg, String inherited, boolean[] changed) {
        if (node instanceof JSONObject) {
            for (Object o : ((JSONObject) node).entrySet()) {
                Map.Entry<Object, Object> e = (Map.Entry<Object, Object>) o;
                Object value = e.getValue();
                if (value == null) continue;
                String key = String.valueOf(e.getKey());
                if (value instanceof JSONObject) {
                    walk(value, cfg, null, changed);
                } else if (value instanceof JSONArray) {
                    walk(value, cfg, key, changed);
                } else {
                    MaskingConfig.Resolved r = cfg.resolve(key, value.toString());
                    if (r != null) {
                        e.setValue(apply(r, value.toString(), cfg));
                        changed[0] = true;
                    }
                }
            }
        } else if (node instanceof JSONArray) {
            JSONArray arr = (JSONArray) node;
            for (int i = 0; i < arr.size(); i++) {
                Object el = arr.get(i);
                if (el == null) continue;
                if (el instanceof JSONObject) {
                    walk(el, cfg, null, changed);
                } else if (el instanceof JSONArray) {
                    walk(el, cfg, inherited, changed);
                } else {
                    MaskingConfig.Resolved r = cfg.resolve(inherited, el.toString());
                    if (r != null) {
                        arr.set(i, apply(r, el.toString(), cfg));
                        changed[0] = true;
                    }
                }
            }
        }
    }

    private static String apply(MaskingConfig.Resolved r, String value, MaskingConfig cfg) {
        switch (r.action) {
            case FULL:    return maskFull(value);
            case EMAIL:   return maskEmail(value);
            case HASH:    return cfg.hashValue(value);
            case PARTIAL: return maskPartial(value, r.keepFirst, r.keepLast);
            default:      return maskFull(value);
        }
    }

    /** Keeps the first {@code keepFirst} and last {@code keepLast} chars; {@code ****} if that would expose everything. */
    public static String maskPartial(String value, int keepFirst, int keepLast) {
        if (value == null || value.isEmpty()) return value;
        if (keepFirst < 0 || keepLast < 0) return FIXED_MASK;
        if ((long) keepFirst + keepLast >= value.length()) return FIXED_MASK;
        StringBuilder sb = new StringBuilder(value.length());
        sb.append(value, 0, keepFirst);
        for (int i = 0, n = value.length() - keepFirst - keepLast; i < n; i++) sb.append('*');
        sb.append(value, value.length() - keepLast, value.length());
        return sb.toString();
    }

    /** Always {@code ****} (hides value and length); null/empty as-is. */
    public static String maskFull(String value) {
        if (value == null || value.isEmpty()) return value;
        return FIXED_MASK;
    }

    /** {@code john@gmail.com} → {@code j***@gmail.com}; values without a local part before '@' are returned as-is. */
    public static String maskEmail(String value) {
        if (value == null || value.isEmpty()) return value;
        int at = value.indexOf('@');
        if (at <= 0) return value;
        String domain = value.substring(at);
        if (at <= 1) return "*" + domain;
        return value.charAt(0) + "***" + domain;
    }

    private static final String OTP_MASK = "****";

    /** Replaces any OTP with a fixed mask; null/empty is returned as-is. Idempotent. */
    public static String maskOtp(String otp) {
        return otp == null || otp.isEmpty() ? otp : OTP_MASK;
    }
}
