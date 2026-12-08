package in.codifi.clickhouse.logs.masking;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keyed hash (HMAC-SHA256) of a value, as {@code <version>:<64 hex>}. The same input always gives
 * the same output (so rows can still be correlated, e.g. by session) but cannot be reversed or
 * guessed without the secret.
 *
 * <p>The secret is fetched from the {@link SecretProvider} on construction; if that fails, retries
 * run in the background (30 s, doubling up to 5 min). Until the secret is available,
 * {@link #hash} returns {@code ****} — never the clear value. Never throws.
 */
public final class ValueHasher {

    private static final Logger log = LoggerFactory.getLogger(ValueHasher.class);

    static final String UNAVAILABLE = "****";
    private static final int MIN_SECRET_CHARS = 16;

    private final SecretProvider provider;
    private final String         version;
    private volatile SecretKeySpec key;
    private volatile boolean       closed;
    private ScheduledExecutorService retry;

    public ValueHasher(SecretProvider provider, String version) {
        this.provider = provider;
        this.version  = version == null || version.trim().isEmpty() ? "v1" : version.trim();
        if (!tryLoad()) {
            retry = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "clickhouse-hash-secret-retry");
                t.setDaemon(true);
                return t;
            });
            schedule(30);
        }
    }

    public boolean isReady() {
        return key != null;
    }

    /** HMAC of the value, or {@code ****} while the secret is unavailable. Null/empty returned as-is. */
    public String hash(String value) {
        if (value == null || value.isEmpty()) return value;
        SecretKeySpec k = key;
        if (k == null) return UNAVAILABLE;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(k);
            byte[] d = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(version.length() + 1 + d.length * 2).append(version).append(':');
            for (byte b : d) sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            return sb.toString();
        } catch (Throwable t) {
            return UNAVAILABLE;
        }
    }

    public void close() {
        closed = true;
        if (retry != null) retry.shutdownNow();
    }

    private boolean tryLoad() {
        try {
            String secret = provider.get();
            if (secret == null || secret.trim().length() < MIN_SECRET_CHARS) {
                log.error("Hash secret is missing or shorter than {} characters; hashed fields are stored as ****",
                        MIN_SECRET_CHARS);
                return false;
            }
            key = new SecretKeySpec(secret.trim().getBytes(StandardCharsets.UTF_8), "HmacSHA256");
            log.info("Hash secret loaded (key version {})", version);
            return true;
        } catch (Throwable t) { // message may hold a path or host, never the secret
            log.error("Could not load hash secret ({}); hashed fields are stored as **** until it loads",
                    t.getClass().getSimpleName());
            return false;
        }
    }

    private void schedule(long delaySeconds) {
        if (closed) return;
        try {
            retry.schedule(() -> {
                if (tryLoad()) {
                    retry.shutdown();
                } else {
                    schedule(Math.min(delaySeconds * 2, 300));
                }
            }, delaySeconds, TimeUnit.SECONDS);
        } catch (Throwable ignored) {
            // executor shut down
        }
    }
}
