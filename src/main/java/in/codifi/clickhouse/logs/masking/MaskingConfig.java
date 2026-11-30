package in.codifi.clickhouse.logs.masking;

import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.function.Function;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Per-project body-masking rules, matched by JSON key name.
 *
 * <p>Three rule types:
 * <ul>
 *   <li><b>partial</b> — {@code key:keepFirst:keepLast}, e.g. {@code pan:3:1} → {@code ABC*****F}.
 *       A key without a ratio uses the built-in rule for a known key, otherwise keep-last-4 ({@code 0:4}).</li>
 *   <li><b>full</b> — always {@code ****} (hides value and length), for secrets.</li>
 *   <li><b>email</b> — first char of the local part + full domain, e.g. {@code j***@gmail.com}.</li>
 * </ul>
 *
 * <p>Keys are matched by <b>exact normalized name</b> (lowercase, {@code _} and {@code -} removed):
 * {@code pan}, {@code PAN} match an entry {@code pan}; {@code pan_no} matches {@code panno}. There is no
 * substring matching — {@code panel}, {@code span}, {@code userId} never match {@code pan}/{@code id}.
 * If a key is in more than one list, full wins over email, and email over partial.
 *
 * <p>Key lists: missing/blank → standard defaults; {@code none} → category disabled; otherwise exactly
 * the keys listed. A malformed partial ratio is WARNed and that key is FULL-masked (fail-safe).
 * Parsing never throws.
 *
 * <p>Properties ({@link #fromProperties}/{@link #fromMap}):
 * {@code clickhouse.masking.enabled} (default false), {@code clickhouse.masking.partial.keys},
 * {@code clickhouse.masking.full.keys}, {@code clickhouse.masking.email.keys}.
 */
public class MaskingConfig {

    private static final Logger log = LoggerFactory.getLogger(MaskingConfig.class);

    public static final String PREFIX = "clickhouse.masking.";
    public static final String NONE   = "none";

    public static final String DEFAULT_PARTIAL_KEYS = "pan:3:1,panno:3:1,aadhaar:0:4,aadhar:0:4,mobile:0:4";
    public static final String DEFAULT_FULL_KEYS    = "otp,password,cvv,pin";
    public static final String DEFAULT_EMAIL_KEYS   = "email";

    /** Built-in ratios used when a partial key is listed without one. */
    private static final Map<String, int[]> KNOWN_PARTIAL = new HashMap<>();
    static {
        KNOWN_PARTIAL.put("pan",     new int[] {3, 1});
        KNOWN_PARTIAL.put("panno",   new int[] {3, 1});
        KNOWN_PARTIAL.put("aadhaar", new int[] {0, 4});
        KNOWN_PARTIAL.put("aadhar",  new int[] {0, 4});
        KNOWN_PARTIAL.put("mobile",  new int[] {0, 4});
    }
    private static final int[] UNKNOWN_PARTIAL = {0, 4};

    private boolean            enabled;
    private Map<String, int[]> partialKeys  = new LinkedHashMap<>();
    private Set<String>        failSafeFull = new LinkedHashSet<>(); // malformed partial entries
    private Set<String>        fullKeys     = new LinkedHashSet<>();
    private Set<String>        emailKeys    = new LinkedHashSet<>();

    /** Masking disabled, no keys. */
    public MaskingConfig() {
    }

    // ---- factories ----

    /** Standard rules, enabled. Override any category with the setters. */
    public static MaskingConfig defaults() {
        return new MaskingConfig().setEnabled(true)
                .setPartialKeys(null).setFullKeys(null).setEmailKeys(null);
    }

    public static MaskingConfig fromProperties(Properties props) {
        if (props == null) return defaults().setEnabled(false);
        return parse(props::getProperty);
    }

    public static MaskingConfig fromMap(Map<String, ?> map) {
        if (map == null) return defaults().setEnabled(false);
        return parse(k -> {
            Object v = map.get(k);
            return v != null ? v.toString() : null;
        });
    }

    private static MaskingConfig parse(Function<String, String> source) {
        try {
            MaskingConfig c = defaults().setEnabled(false);
            String en = trimToNull(source.apply(PREFIX + "enabled"));
            if (en != null) {
                if (en.equalsIgnoreCase("true"))       c.enabled = true;
                else if (!en.equalsIgnoreCase("false")) log.warn("Invalid {}enabled='{}'; using false", PREFIX, en);
            }
            c.setPartialKeys(source.apply(PREFIX + "partial.keys"));
            c.setFullKeys(source.apply(PREFIX + "full.keys"));
            c.setEmailKeys(source.apply(PREFIX + "email.keys"));
            return c;
        } catch (Exception e) {
            log.warn("Could not read masking config ({}); using standard rules, masking disabled", e.getMessage());
            return safeDefaultsDisabled();
        }
    }

    private static MaskingConfig safeDefaultsDisabled() {
        try {
            return defaults().setEnabled(false);
        } catch (Exception e) {
            return new MaskingConfig();
        }
    }

    // ---- fluent setters ----

    public MaskingConfig setEnabled(boolean enabled) {
        this.enabled = enabled;
        return this;
    }

    /**
     * CSV of {@code key[:keepFirst:keepLast]}. Blank/null → defaults; {@code none} → disabled.
     * Malformed ratios are WARNed and the key is FULL-masked instead.
     */
    public MaskingConfig setPartialKeys(String csv) {
        Map<String, int[]> parsed = new LinkedHashMap<>();
        Set<String>        bad    = new LinkedHashSet<>();
        try {
            String src = trimToNull(csv);
            if (src == null) src = DEFAULT_PARTIAL_KEYS;
            if (!src.equalsIgnoreCase(NONE)) {
                for (String raw : src.split(",")) {
                    String entry = raw.trim();
                    if (entry.isEmpty()) continue;
                    String[] parts = entry.split(":", -1);
                    String key = normalizeKey(parts[0]);
                    if (key.isEmpty()) {
                        log.warn("Ignoring {}partial.keys entry '{}' with empty key", PREFIX, entry);
                        continue;
                    }
                    if (parts.length == 1) {
                        int[] known = KNOWN_PARTIAL.get(key);
                        parsed.put(key, (known != null ? known : UNKNOWN_PARTIAL).clone());
                    } else {
                        int[] ratio = parts.length == 3 ? parseRatio(parts[1], parts[2]) : null;
                        if (ratio != null) {
                            parsed.put(key, ratio);
                        } else {
                            log.warn("Malformed {}partial.keys entry '{}' (expected key:keepFirst:keepLast); "
                                    + "key '{}' will be FULL-masked", PREFIX, entry, key);
                            bad.add(key);
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Could not parse {}partial.keys ({}); keeping previous partial rules", PREFIX, e.getMessage());
            return this;
        }
        bad.removeAll(parsed.keySet()); // a later valid entry for the same key wins
        this.partialKeys  = parsed;
        this.failSafeFull = bad;
        return this;
    }

    /** CSV of keys. Blank/null → defaults; {@code none} → disabled. */
    public MaskingConfig setFullKeys(String csv) {
        Set<String> s = parseKeySet(csv, DEFAULT_FULL_KEYS, "full.keys");
        if (s != null) this.fullKeys = s;
        return this;
    }

    /** CSV of keys. Blank/null → defaults; {@code none} → disabled. */
    public MaskingConfig setEmailKeys(String csv) {
        Set<String> s = parseKeySet(csv, DEFAULT_EMAIL_KEYS, "email.keys");
        if (s != null) this.emailKeys = s;
        return this;
    }

    // ---- getters ----

    public boolean isEnabled() { return enabled; }

    /** Normalized key → {keepFirst, keepLast}. Copies — mutating them has no effect. */
    public Map<String, int[]> getPartialKeys() {
        Map<String, int[]> copy = new LinkedHashMap<>();
        partialKeys.forEach((k, v) -> copy.put(k, v.clone()));
        return Collections.unmodifiableMap(copy);
    }

    /** Configured full keys plus any partial keys FULL-masked because their ratio was malformed. */
    public Set<String> getFullKeys() {
        Set<String> all = new LinkedHashSet<>(fullKeys);
        all.addAll(failSafeFull);
        return Collections.unmodifiableSet(all);
    }

    public Set<String> getEmailKeys() { return Collections.unmodifiableSet(emailKeys); }

    // ---- lookup (used by MaskingUtil) ----

    public enum Rule { NONE, FULL, EMAIL, PARTIAL }

    /** Rule for an already-normalized key. Precedence: FULL, EMAIL, PARTIAL. */
    public Rule ruleFor(String normalizedKey) {
        if (normalizedKey == null) return Rule.NONE;
        if (fullKeys.contains(normalizedKey) || failSafeFull.contains(normalizedKey)) return Rule.FULL;
        if (emailKeys.contains(normalizedKey))   return Rule.EMAIL;
        if (partialKeys.containsKey(normalizedKey)) return Rule.PARTIAL;
        return Rule.NONE;
    }

    /** {keepFirst, keepLast} for a normalized partial key, or null. Internal array — do not mutate. */
    public int[] partialRatio(String normalizedKey) {
        return partialKeys.get(normalizedKey);
    }

    /** Trim, lowercase and strip {@code _} / {@code -}. Null → empty string. */
    public static String normalizeKey(String key) {
        if (key == null) return "";
        String k = key.trim();
        StringBuilder sb = new StringBuilder(k.length());
        for (int i = 0; i < k.length(); i++) {
            char ch = k.charAt(i);
            if (ch == '_' || ch == '-') continue;
            sb.append(ch);
        }
        return sb.toString().toLowerCase(Locale.ROOT);
    }

    @Override
    public String toString() {
        StringBuilder p = new StringBuilder();
        partialKeys.forEach((k, v) -> {
            if (p.length() > 0) p.append(',');
            p.append(k).append(':').append(v[0]).append(':').append(v[1]);
        });
        return "MaskingConfig{enabled=" + enabled + ", partial=[" + p + "], full=" + getFullKeys()
                + ", email=" + emailKeys + "}";
    }

    // ---- helpers ----

    private static int[] parseRatio(String first, String last) {
        try {
            int f = Integer.parseInt(first.trim());
            int l = Integer.parseInt(last.trim());
            if (f < 0 || l < 0) return null;
            return new int[] {f, l};
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Set<String> parseKeySet(String csv, String defaults, String name) {
        try {
            String src = trimToNull(csv);
            if (src == null) src = defaults;
            Set<String> out = new LinkedHashSet<>();
            if (src.equalsIgnoreCase(NONE)) return out;
            for (String raw : src.split(",")) {
                String k = normalizeKey(raw);
                if (!k.isEmpty()) out.add(k);
            }
            return out;
        } catch (Exception e) {
            log.warn("Could not parse {}{} ({}); keeping previous rules", PREFIX, name, e.getMessage());
            return null;
        }
    }

    private static String trimToNull(String s) {
        if (s == null) return null;
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }
}
