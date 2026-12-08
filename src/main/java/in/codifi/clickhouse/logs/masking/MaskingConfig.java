package in.codifi.clickhouse.logs.masking;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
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
 * <p>Key lists: nothing is masked unless you list it (missing/blank/{@code none} → empty). The
 * optional preset {@code india-pii} adds the old standard keys ({@link #DEFAULT_PARTIAL_KEYS} etc.).
 * A malformed partial ratio is WARNed and that key is FULL-masked (fail-safe). Parsing never throws.
 *
 * <p><b>Rules</b> ({@link MaskingRule}) are the flexible form: exact key names and/or a key regex, an
 * optional value regex, and an action — {@code partial} (keep first/last N), {@code full},
 * {@code email} or {@code hash} (HMAC with a secret from a {@link SecretProvider}). Rules are checked
 * in order, first match wins, before the key lists above.
 *
 * <p>Properties ({@link #fromProperties}/{@link #fromMap}):
 * <pre>
 * clickhouse.masking.enabled=true
 * clickhouse.masking.preset=india-pii                  (optional)
 * clickhouse.masking.rules=pan,aadhaar,session         (names; then per rule:)
 * clickhouse.masking.rule.pan.key=pan,panno            exact names, any depth
 * clickhouse.masking.rule.pan.key.regex=.*pan.*        optional, whole key, case-insensitive
 * clickhouse.masking.rule.pan.value.regex=[A-Z]{5}[0-9]{4}[A-Z]   optional, whole value
 * clickhouse.masking.rule.pan.action=partial           partial | full | email | hash
 * clickhouse.masking.rule.pan.keep.first=1
 * clickhouse.masking.rule.pan.keep.last=4
 * clickhouse.masking.hash.secret.env=CH_HASH_SECRET    or hash.secret.file=/path ; or setSecretProvider(..)
 * clickhouse.masking.hash.key.version=v1
 * clickhouse.masking.hash.columns=session              whole table columns to hash
 * </pre>
 * Legacy lists {@code partial.keys}, {@code full.keys}, {@code email.keys} still work.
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
    private final List<MaskingRule> rules   = new ArrayList<>();

    // hashing
    private SecretProvider     secretProvider;
    private String             hashKeyVersion = "v1";
    private Set<String>        hashColumns  = new LinkedHashSet<>();
    private volatile ValueHasher hasher;
    private boolean            warnedNoSecret;

    /** Masking disabled, no keys. */
    public MaskingConfig() {
    }

    // ---- factories ----

    /** Enabled, with no keys: add rules/keys yourself (or {@link #applyPreset}). */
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
            String preset = trimToNull(source.apply(PREFIX + "preset"));
            if (preset != null) c.applyPreset(preset);
            parseRules(c, source);
            String env  = trimToNull(source.apply(PREFIX + "hash.secret.env"));
            String file = trimToNull(source.apply(PREFIX + "hash.secret.file"));
            if (env != null)       c.secretProvider = SecretProvider.fromEnv(env);
            else if (file != null) c.secretProvider = SecretProvider.fromFile(file);
            String ver = trimToNull(source.apply(PREFIX + "hash.key.version"));
            if (ver != null) c.hashKeyVersion = ver;
            c.setHashColumns(source.apply(PREFIX + "hash.columns"));
            return c;
        } catch (Exception e) {
            log.warn("Could not read masking config ({}); using standard rules, masking disabled", e.getMessage());
            return safeDefaultsDisabled();
        }
    }

    private static void parseRules(MaskingConfig c, Function<String, String> source) {
        String names = trimToNull(source.apply(PREFIX + "rules"));
        if (names == null) return;
        for (String raw : names.split(",")) {
            String n = raw.trim();
            if (n.isEmpty()) continue;
            String p = PREFIX + "rule." + n + ".";
            try {
                String keys = trimToNull(source.apply(p + "key"));
                String kre  = trimToNull(source.apply(p + "key.regex"));
                String vre  = trimToNull(source.apply(p + "value.regex"));
                String act  = trimToNull(source.apply(p + "action"));

                MaskingRule.Action action;
                try {
                    action = act == null ? MaskingRule.Action.FULL : MaskingRule.Action.valueOf(act.toUpperCase(Locale.ROOT));
                    if (act == null) log.warn("Masking rule '{}' has no action; using FULL", n);
                } catch (IllegalArgumentException e) {
                    log.warn("Masking rule '{}' has unknown action '{}'; using FULL", n, act);
                    action = MaskingRule.Action.FULL;
                }
                int first = parseInt(source.apply(p + "keep.first"), 0, n);
                int last  = parseInt(source.apply(p + "keep.last"), 4, n);

                MaskingRule.Builder b = MaskingRule.builder(n, action).keep(first, last);
                if (keys != null) b.keys(keys.split(","));
                try {
                    b.keyRegex(kre);
                    b.valueRegex(vre);
                } catch (java.util.regex.PatternSyntaxException e) {
                    // Fail safe: an unusable regex must not silently expose data.
                    if (keys != null) {
                        log.error("Masking rule '{}' has an invalid regex ({}); its keys {} are FULL-masked instead",
                                n, e.getDescription(), keys);
                        c.addRule(MaskingRule.builder(n, MaskingRule.Action.FULL).keys(keys.split(",")).build());
                    } else {
                        log.error("Masking rule '{}' has an invalid regex ({}) and no key list; rule SKIPPED",
                                n, e.getDescription());
                    }
                    continue;
                }
                MaskingRule rule = b.build();
                if (!rule.hasKeyCriteria() && vre == null) {
                    log.error("Masking rule '{}' has no key, key.regex or value.regex; rule SKIPPED", n);
                    continue;
                }
                c.addRule(rule);
            } catch (Exception e) {
                log.error("Could not read masking rule '{}' ({}); rule SKIPPED", n, e.getMessage());
            }
        }
    }

    private static int parseInt(String v, int def, String rule) {
        String t = trimToNull(v);
        if (t == null) return def;
        try {
            return Math.max(0, Integer.parseInt(t));
        } catch (NumberFormatException e) {
            log.warn("Masking rule '{}': invalid number '{}'; using {}", rule, t, def);
            return def;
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
     * CSV of {@code key[:keepFirst:keepLast]}. Blank/null/{@code none} → no keys.
     * Malformed ratios are WARNed and the key is FULL-masked instead.
     */
    public MaskingConfig setPartialKeys(String csv) {
        Map<String, int[]> parsed = new LinkedHashMap<>();
        Set<String>        bad    = new LinkedHashSet<>();
        try {
            String src = trimToNull(csv);
            if (src == null) src = NONE;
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

    /** CSV of keys. Blank/null/{@code none} → no keys. */
    public MaskingConfig setFullKeys(String csv) {
        Set<String> s = parseKeySet(csv, NONE, "full.keys");
        if (s != null) this.fullKeys = s;
        return this;
    }

    /** CSV of keys. Blank/null/{@code none} → no keys. */
    public MaskingConfig setEmailKeys(String csv) {
        Set<String> s = parseKeySet(csv, NONE, "email.keys");
        if (s != null) this.emailKeys = s;
        return this;
    }

    /** Adds a rule (checked in the order added, before the key lists). */
    public MaskingConfig addRule(MaskingRule rule) {
        if (rule != null) rules.add(rule);
        return this;
    }

    /** Supplies the hash secret (see {@link SecretProvider}). Fetched at logger start-up. */
    public MaskingConfig setSecretProvider(SecretProvider provider) {
        this.secretProvider = provider;
        return this;
    }

    /** Label stored in front of each hash ({@code v1:...}) so the secret can be rotated. Default {@code v1}. */
    public MaskingConfig setHashKeyVersion(String version) {
        String v = trimToNull(version);
        if (v != null) this.hashKeyVersion = v;
        return this;
    }

    /** CSV of table column names (e.g. {@code session}) whose whole value is hashed on insert. */
    public MaskingConfig setHashColumns(String csv) {
        Set<String> out = new LinkedHashSet<>();
        String src = trimToNull(csv);
        if (src != null && !src.equalsIgnoreCase(NONE)) {
            for (String c : src.split(",")) {
                String t = c.trim().toLowerCase(Locale.ROOT);
                if (!t.isEmpty()) out.add(t);
            }
        }
        this.hashColumns = out;
        return this;
    }

    /** Adds the keys of a preset to the key lists. Only {@code india-pii} exists (the old standard keys). */
    public MaskingConfig applyPreset(String name) {
        if (name == null || !name.trim().equalsIgnoreCase("india-pii")) {
            log.warn("Unknown masking preset '{}' ignored (known: india-pii)", name);
            return this;
        }
        MaskingConfig p = new MaskingConfig();
        p.setPartialKeys(DEFAULT_PARTIAL_KEYS).setFullKeys(DEFAULT_FULL_KEYS).setEmailKeys(DEFAULT_EMAIL_KEYS);
        p.partialKeys.forEach(partialKeys::putIfAbsent);
        fullKeys.addAll(p.fullKeys);
        emailKeys.addAll(p.emailKeys);
        return this;
    }

    // ---- hashing ----

    /**
     * Fetches the hash secret now (once). Called by the logger at start-up so the secret is loaded
     * during initial load; also called lazily on first use. Never throws.
     */
    public synchronized void init() {
        if (hasher != null || secretProvider == null) return;
        hasher = new ValueHasher(secretProvider, hashKeyVersion);
    }

    /** Hash of the value, or {@code ****} when no secret provider is set or the secret isn't loaded yet. */
    public String hashValue(String value) {
        if (value == null || value.isEmpty()) return value;
        init();
        ValueHasher h = hasher;
        if (h == null) {
            if (!warnedNoSecret) {
                warnedNoSecret = true;
                log.error("A masking rule/column needs hashing but no SecretProvider is configured; storing ****");
            }
            return ValueHasher.UNAVAILABLE;
        }
        return h.hash(value);
    }

    /** True when whole columns are hashed. */
    public boolean hasColumnProtection() {
        return enabled && !hashColumns.isEmpty();
    }

    /** Hashes the value when {@code column} is a configured hash column; otherwise returns it as-is. */
    public String protectColumn(String column, String value) {
        if (!enabled || value == null || column == null || hashColumns.isEmpty()) return value;
        return hashColumns.contains(column.toLowerCase(Locale.ROOT)) ? hashValue(value) : value;
    }

    /** Stops the secret-retry thread. Called on logger shutdown. */
    public synchronized void close() {
        if (hasher != null) hasher.close();
    }

    // ---- resolution (used by MaskingUtil) ----

    /** What to do with one value. */
    public static final class Resolved {
        public final MaskingRule.Action action;
        public final int keepFirst;
        public final int keepLast;

        Resolved(MaskingRule.Action action, int keepFirst, int keepLast) {
            this.action = action;
            this.keepFirst = keepFirst;
            this.keepLast = keepLast;
        }
    }

    /**
     * @param rawKey JSON key (or null when none), @param value the scalar as text.
     * @return the action to apply, or null to leave the value alone. Rules first (in order), then key lists.
     */
    public Resolved resolve(String rawKey, String value) {
        for (MaskingRule r : rules) {
            if (r.matches(rawKey, value)) return new Resolved(r.action(), r.keepFirst(), r.keepLast());
        }
        if (rawKey == null) return null;
        String nk = normalizeKey(rawKey);
        switch (ruleFor(nk)) {
            case FULL:  return new Resolved(MaskingRule.Action.FULL, 0, 0);
            case EMAIL: return new Resolved(MaskingRule.Action.EMAIL, 0, 0);
            case PARTIAL: {
                int[] r = partialKeys.get(nk);
                return r != null ? new Resolved(MaskingRule.Action.PARTIAL, r[0], r[1])
                                 : new Resolved(MaskingRule.Action.FULL, 0, 0);
            }
            default:    return null;
        }
    }

    // ---- getters ----

    public List<MaskingRule> getRules() { return Collections.unmodifiableList(rules); }
    public Set<String> getHashColumns() { return Collections.unmodifiableSet(hashColumns); }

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
                + ", email=" + emailKeys + ", rules=" + rules
                + ", hashColumns=" + hashColumns + ", hashSecret=" + (secretProvider != null ? "provider set" : "none") + "}";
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
