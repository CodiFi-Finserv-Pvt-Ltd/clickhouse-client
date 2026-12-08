package in.codifi.clickhouse.logs.masking;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * Supplies the secret used to hash values (HMAC key). The secret never lives in code or in the
 * library's config: the application implements this (e.g. fetch from AWS Secrets Manager or
 * HashiCorp Vault) and hands it to {@link MaskingConfig#setSecretProvider}.
 *
 * <p>{@link #get()} is called once at startup and again, in the background, if that call fails.
 * It may throw — the library then stores {@code ****} instead of the value until a call succeeds;
 * a value is never stored in clear because the secret is missing.
 */
@FunctionalInterface
public interface SecretProvider {

    /** The secret (at least 16 characters). May block (e.g. a network call) and may throw. */
    String get() throws Exception;

    /** Reads an environment variable. */
    static SecretProvider fromEnv(String name) {
        return () -> {
            String v = System.getenv(name);
            if (v == null || v.trim().isEmpty()) throw new IllegalStateException("env var " + name + " is not set");
            return v;
        };
    }

    /** Reads a file (e.g. a Kubernetes secret mounted as a volume). */
    static SecretProvider fromFile(String path) {
        return () -> new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8);
    }
}
