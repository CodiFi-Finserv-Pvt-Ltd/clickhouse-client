package in.codifi.clickhouse.logs.util;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class MaskingUtilTest {

    @Test
    void masksKnownKeysInNestedJson() {
        String out = MaskingUtil.maskJson("{\"mobile\":\"9876543210\",\"a\":{\"email\":\"abcdefgh@x.com\"}}");
        assertFalse(out.contains("9876543210"));
        assertTrue(out.contains("98******10"));
        assertFalse(out.contains("abcdefgh"));
    }

    @Test
    void nonJsonAndEmptyReturnedAsIs() {
        assertEquals("not json", MaskingUtil.maskJson("not json"));
        assertNull(MaskingUtil.maskJson(null));
        assertEquals("", MaskingUtil.maskJson(""));
    }

    @Test
    void otpIsMaskedAndIdempotent() {
        assertEquals("****", MaskingUtil.maskOtp("123456"));
        assertEquals("****", MaskingUtil.maskOtp(MaskingUtil.maskOtp("123456")));
        assertNull(MaskingUtil.maskOtp(null));
    }
}
