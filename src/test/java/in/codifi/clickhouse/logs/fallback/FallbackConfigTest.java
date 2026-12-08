package in.codifi.clickhouse.logs.fallback;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Collections;

import org.junit.jupiter.api.Test;

class FallbackConfigTest {

    @Test
    void enabledByDefault() {
        assertTrue(FallbackConfig.defaults().isEnabled());
        assertTrue(FallbackConfig.fromMap(Collections.emptyMap()).isEnabled());
        assertTrue(FallbackConfig.fromProperties(null).isEnabled());
    }

    @Test
    void explicitOffIsHonoured() {
        assertFalse(FallbackConfig.disabled().isEnabled());
        assertFalse(FallbackConfig.fromMap(Collections.singletonMap("clickhouse.fallback.enabled", "false")).isEnabled());
    }

    @Test
    void queueCapForcesEnabledAndAllTypes() {
        FallbackConfig c = FallbackConfig.disabled().forceEnabledForQueueCap();
        assertTrue(c.isEnabled());
        assertEquals(LogType.values().length, c.getLogTypes().size());
    }

    @Test
    void createWithNoConfigUsesDiskDefaults() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("fbtest");
        String old = System.getProperty("user.dir");
        System.setProperty("user.dir", dir.toString());
        try {
            FallbackManager m = FallbackManager.create(FallbackConfig.defaults(), null, "logs_db", false);
            assertNotNull(m);
            assertTrue(java.nio.file.Files.isDirectory(dir.resolve("clickhouse-fallback")));
            m.shutdown();
        } finally {
            System.setProperty("user.dir", old);
        }
    }
}
