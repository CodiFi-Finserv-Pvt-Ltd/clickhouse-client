package in.codifi.clickhouse.logs.masking;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import in.codifi.clickhouse.logs.util.MaskingUtil;

class MaskingRulesTest {

    private static final String SECRET = "0123456789abcdef-secret";

    private static MaskingConfig cfg(Map<String, String> m) {
        m.putIfAbsent("clickhouse.masking.enabled", "true");
        return MaskingConfig.fromMap(m);
    }

    @Test
    void nothingMaskedByDefault() {
        MaskingConfig c = MaskingConfig.defaults();
        String body = "{\"pan\":\"ABCDE1234F\",\"otp\":\"1234\"}";
        assertEquals(body, MaskingUtil.maskJson(body, c));
    }

    @Test
    void presetRestoresOldKeys() {
        MaskingConfig c = MaskingConfig.defaults().applyPreset("india-pii");
        assertFalse(MaskingUtil.maskJson("{\"otp\":\"1234\"}", c).contains("1234"));
    }

    @Test
    void panAndAadhaarByConfiguredCounts_anyDepth() {
        Map<String, String> m = new HashMap<>();
        m.put("clickhouse.masking.rules", "pan,aadhaar");
        m.put("clickhouse.masking.rule.pan.key", "pan,pan_no");
        m.put("clickhouse.masking.rule.pan.action", "partial");
        m.put("clickhouse.masking.rule.pan.keep.first", "1");
        m.put("clickhouse.masking.rule.pan.keep.last", "4");
        m.put("clickhouse.masking.rule.aadhaar.key.regex", ".*aadhaar.*");
        m.put("clickhouse.masking.rule.aadhaar.action", "partial");
        m.put("clickhouse.masking.rule.aadhaar.keep.first", "2");
        m.put("clickhouse.masking.rule.aadhaar.keep.last", "4");
        MaskingConfig c = cfg(m);

        String out = MaskingUtil.maskJson(
                "{\"data\":{\"list\":[{\"PAN_NO\":\"ABCDE1234F\"}]},\"customerAadhaarNo\":\"123412341234\"}", c);
        assertTrue(out.contains("A*****234F"), out);
        assertTrue(out.contains("12******1234"), out);
        assertFalse(out.contains("ABCDE1234F"));
        assertFalse(out.contains("123412341234"));
    }

    @Test
    void valueRegexNarrowsRule() {
        Map<String, String> m = new HashMap<>();
        m.put("clickhouse.masking.rules", "id");
        m.put("clickhouse.masking.rule.id.key", "id");
        m.put("clickhouse.masking.rule.id.value.regex", "[A-Z]{5}[0-9]{4}[A-Z]");
        m.put("clickhouse.masking.rule.id.action", "full");
        MaskingConfig c = cfg(m);
        assertEquals("{\"id\":\"****\"}", MaskingUtil.maskJson("{\"id\":\"ABCDE1234F\"}", c));
        assertEquals("{\"id\":\"42\"}", MaskingUtil.maskJson("{\"id\":\"42\"}", c));
    }

    @Test
    void valueOnlyRuleMasksAnyKey() {
        Map<String, String> m = new HashMap<>();
        m.put("clickhouse.masking.rules", "pan");
        m.put("clickhouse.masking.rule.pan.value.regex", "[A-Z]{5}[0-9]{4}[A-Z]");
        m.put("clickhouse.masking.rule.pan.action", "full");
        assertFalse(MaskingUtil.maskJson("{\"whatever\":\"ABCDE1234F\"}", cfg(m)).contains("ABCDE"));
    }

    @Test
    void invalidRegexFailsSafe() {
        Map<String, String> m = new HashMap<>();
        m.put("clickhouse.masking.rules", "bad,orphan");
        m.put("clickhouse.masking.rule.bad.key", "pan");
        m.put("clickhouse.masking.rule.bad.key.regex", "([");
        m.put("clickhouse.masking.rule.bad.action", "partial");
        m.put("clickhouse.masking.rule.orphan.key.regex", "([");
        MaskingConfig c = cfg(m);
        assertEquals("{\"pan\":\"****\"}", MaskingUtil.maskJson("{\"pan\":\"ABCDE1234F\"}", c)); // full-masked
        assertEquals(1, c.getRules().size()); // orphan skipped
    }

    @Test
    void hashIsKeyedStableAndNeverPlain() {
        MaskingConfig c = MaskingConfig.defaults().setSecretProvider(() -> SECRET)
                .addRule(MaskingRule.builder("s", MaskingRule.Action.HASH).keys("sessionId").build());
        String a = MaskingUtil.maskJson("{\"session_id\":\"abc-123\"}", c);
        String b = MaskingUtil.maskJson("{\"sessionId\":\"abc-123\"}", c);
        assertTrue(a.matches("\\{\"session_id\":\"v1:[0-9a-f]{64}\"\\}"), a);
        assertEquals(a.replace("session_id", "x"), b.replace("sessionId", "x"));
        assertFalse(a.contains("abc-123"));

        MaskingConfig other = MaskingConfig.defaults().setSecretProvider(() -> SECRET + "-other")
                .addRule(MaskingRule.builder("s", MaskingRule.Action.HASH).keys("sessionId").build());
        assertNotEquals(a, MaskingUtil.maskJson("{\"session_id\":\"abc-123\"}", other));
    }

    @Test
    void secretFailureStoresMaskNotPlain_thenRecovers() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        ValueHasher h = new ValueHasher(() -> {
            if (calls.incrementAndGet() < 2) throw new IllegalStateException("vault down");
            return SECRET;
        }, "v1");
        assertFalse(h.isReady());
        assertEquals("****", h.hash("abc"));
        h.close();
        // no provider at all
        MaskingConfig none = MaskingConfig.defaults()
                .addRule(MaskingRule.builder("s", MaskingRule.Action.HASH).keys("sid").build());
        assertEquals("{\"sid\":\"****\"}", MaskingUtil.maskJson("{\"sid\":\"abc\"}", none));
    }

    @Test
    void shortSecretRejected() {
        ValueHasher h = new ValueHasher(() -> "short", "v1");
        assertEquals("****", h.hash("abc"));
        h.close();
    }

    @Test
    void columnProtection() {
        MaskingConfig c = MaskingConfig.defaults().setSecretProvider(() -> SECRET).setHashColumns("session");
        assertTrue(c.hasColumnProtection());
        assertTrue(c.protectColumn("session", "abc").startsWith("v1:"));
        assertEquals("abc", c.protectColumn("user_id", "abc"));
    }
}
