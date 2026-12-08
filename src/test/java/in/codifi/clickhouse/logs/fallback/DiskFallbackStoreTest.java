package in.codifi.clickhouse.logs.fallback;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DiskFallbackStoreTest {

    @TempDir
    Path tmp;

    @Test
    void writeListReadRenameDelete() throws Exception {
        DiskFallbackStore s = new DiskFallbackStore(tmp.toString());
        s.write("sms/mod/host1_1.jsonl", "abc".getBytes());

        List<FallbackStore.Entry> found = s.list("host1");
        assertEquals(1, found.size());
        assertEquals(3, found.get(0).size);
        assertArrayEquals("abc".getBytes(), s.read("sms/mod/host1_1.jsonl"));

        assertTrue(s.rename("sms/mod/host1_1.jsonl", "sms/mod/host2_1.jsonl"));
        assertFalse(s.rename("sms/mod/host1_1.jsonl", "sms/mod/host3_1.jsonl"));
        assertEquals(1, s.list("host2").size());

        s.delete("sms/mod/host2_1.jsonl");
        assertTrue(s.list("host2").isEmpty());
    }

    @Test
    void missingBaseDirIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> new DiskFallbackStore(tmp.resolve("nope").toString()));
    }
}
