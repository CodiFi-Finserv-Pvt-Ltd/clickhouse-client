package in.codifi.clickhouse.logs.masking;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * One masking rule: <i>which</i> JSON values (by key and/or value pattern) and <i>what to do</i>.
 *
 * <p>Key match (any of): exact names ({@link #keys}, compared after normalizing — lowercase, {@code _}
 * and {@code -} removed) or {@link #keyRegex} (case-insensitive, must match the whole key). Optional
 * {@link #valueRegex} (whole value must match) narrows it. A rule with no key criteria applies to
 * every value that matches the value regex. Keys may be at any depth, in requests or responses.
 */
public final class MaskingRule {

    public enum Action { PARTIAL, FULL, EMAIL, HASH }

    private static final int MAX_REGEX_INPUT = 10_000;

    private final String        name;
    private final Set<String>   keys;
    private final Pattern       keyRegex;
    private final Pattern       valueRegex;
    private final Action        action;
    private final int           keepFirst;
    private final int           keepLast;

    private MaskingRule(Builder b) {
        this.name       = b.name;
        this.keys       = Collections.unmodifiableSet(b.keys);
        this.keyRegex   = b.keyRegex;
        this.valueRegex = b.valueRegex;
        this.action     = b.action;
        this.keepFirst  = b.keepFirst;
        this.keepLast   = b.keepLast;
    }

    public static Builder builder(String name, Action action) {
        return new Builder(name, action);
    }

    public String name()     { return name; }
    public Action action()   { return action; }
    public int    keepFirst() { return keepFirst; }
    public int    keepLast()  { return keepLast; }

    public boolean hasKeyCriteria() {
        return !keys.isEmpty() || keyRegex != null;
    }

    /** @param rawKey the JSON key, or null when the value has no key (e.g. a top-level array element) */
    public boolean matches(String rawKey, String value) {
        if (hasKeyCriteria()) {
            if (rawKey == null) return false;
            boolean ok = keys.contains(MaskingConfig.normalizeKey(rawKey))
                    || (keyRegex != null && keyRegex.matcher(rawKey).matches());
            if (!ok) return false;
        }
        if (valueRegex != null) {
            if (value == null || value.length() > MAX_REGEX_INPUT) return false;
            return valueRegex.matcher(value).matches();
        }
        return true;
    }

    @Override
    public String toString() {
        return "rule " + name + "{" + action + (action == Action.PARTIAL ? " " + keepFirst + ":" + keepLast : "")
                + ", keys=" + keys + ", keyRegex=" + keyRegex + ", valueRegex=" + valueRegex + "}";
    }

    public static final class Builder {
        private final String      name;
        private final Action      action;
        private final Set<String> keys = new LinkedHashSet<>();
        private Pattern keyRegex;
        private Pattern valueRegex;
        private int keepFirst = 0;
        private int keepLast  = 4;

        private Builder(String name, Action action) {
            this.name   = name;
            this.action = action;
        }

        /** Exact key names (normalized on match). */
        public Builder keys(String... names) {
            for (String n : names) {
                String k = MaskingConfig.normalizeKey(n);
                if (!k.isEmpty()) keys.add(k);
            }
            return this;
        }

        /** @throws java.util.regex.PatternSyntaxException if the regex is invalid */
        public Builder keyRegex(String regex) {
            this.keyRegex = regex == null || regex.trim().isEmpty() ? null
                    : Pattern.compile(regex.trim(), Pattern.CASE_INSENSITIVE);
            return this;
        }

        /** @throws java.util.regex.PatternSyntaxException if the regex is invalid */
        public Builder valueRegex(String regex) {
            this.valueRegex = regex == null || regex.trim().isEmpty() ? null : Pattern.compile(regex.trim());
            return this;
        }

        /** Characters kept visible at the start and end (PARTIAL only). */
        public Builder keep(int first, int last) {
            this.keepFirst = Math.max(0, first);
            this.keepLast  = Math.max(0, last);
            return this;
        }

        public MaskingRule build() {
            return new MaskingRule(this);
        }
    }
}
