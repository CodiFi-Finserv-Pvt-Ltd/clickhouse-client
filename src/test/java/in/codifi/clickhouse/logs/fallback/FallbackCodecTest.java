package in.codifi.clickhouse.logs.fallback;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.Test;

import in.codifi.clickhouse.logs.model.SmsLogModel;

class FallbackCodecTest {

    @Test
    void smsRoundTrip() throws Exception {
        SmsLogModel m = new SmsLogModel();
        m.setUserId("U1");
        m.setMobile("9876543210");
        m.setSentStatus("SENT");

        byte[] data = FallbackCodec.encode(LogType.SMS, Collections.singletonList(m), false, UnaryOperator.identity());
        FallbackCodec.Decoded d = FallbackCodec.decode(data);

        assertEquals(LogType.SMS, d.type);
        assertEquals(1, d.rows.size());
        SmsLogModel r = (SmsLogModel) d.rows.get(0);
        assertEquals("U1", r.getUserId());
        assertEquals("SENT", r.getSentStatus());
    }

    @Test
    void rowCountMismatchIsRejected() {
        String bad = "{\"_fallback\":1,\"logType\":\"sms\",\"masked\":false,\"rows\":2}\n{\"userId\":\"U1\"}\n";
        assertThrows(Exception.class, () -> FallbackCodec.decode(bad.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void garbageIsRejected() {
        assertThrows(Exception.class, () -> FallbackCodec.decode("garbage".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void logTypeConfigSpellings() {
        assertEquals(LogType.REST, LogType.fromConfig(" REST "));
        assertEquals(LogType.REST, LogType.fromConfig("rest_access"));
        assertNull(LogType.fromConfig("bogus"));
    }

    @Test
    void columnMapperHashesNamedColumnInFile() throws Exception {
        in.codifi.clickhouse.logs.model.AccessLogModel m = new in.codifi.clickhouse.logs.model.AccessLogModel();
        m.setUserId("U1");
        m.setSession("sess-123");
        byte[] data = FallbackCodec.encode(LogType.ACCESS, Collections.singletonList(m), true,
                UnaryOperator.identity(), (col, v) -> "session".equals(col) ? "H(" + v + ")" : v);
        String text = new String(data, StandardCharsets.UTF_8);
        assertTrue(text.contains("H(sess-123)"));
        assertTrue(text.contains("\"U1\""));
    }
}
