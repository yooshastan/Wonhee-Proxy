package com.yooshastan.wonheeproxy;

import java.io.File;
import java.io.IOException;
import java.io.FileOutputStream;
import java.io.BufferedWriter;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Offline, explicit DNS tracker policy. No download, reporting, or telemetry. */
final class RootTrackerPolicy {
    private RootTrackerPolicy() { }

    // Deliberately narrow baseline to reduce site breakage. These are not a
    // substitute for a maintained, independently audited filtering catalog.
    private static final List<String> BUILT_INS = Collections.unmodifiableList(Arrays.asList(
            "app-measurement.com", "google-analytics.com", "doubleclick.net",
            "googlesyndication.com", "adservice.google.com", "analytics.twitter.com",
            "ads.yahoo.com", "scorecardresearch.com", "pixel.facebook.com"));

    static List<String> builtIns() { return BUILT_INS; }

    static final class Config {
        final boolean enabled;
        final List<String> blocked;
        final List<String> allowed;

        Config(boolean enabled, List<String> blocked, List<String> allowed) {
            this.enabled = enabled;
            this.blocked = blocked;
            this.allowed = allowed;
        }

        String serialized() {
            if (!enabled) return "";
            StringBuilder result = new StringBuilder();
            for (String domain : blocked) result.append("block ").append(domain).append('\n');
            for (String domain : allowed) result.append("allow ").append(domain).append('\n');
            return result.toString();
        }

        /**
         * Stream the policy rather than materializing large imports into one
         * String. Apply a strict 24-MiB limit before creating a root-side file.
         */
        void writeTo(FileOutputStream out) throws IOException {
            if (!enabled) return;
            final long limit = 24L * 1024 * 1024;
            long bytes = 0;
            BufferedWriter writer = new BufferedWriter(
                    new OutputStreamWriter(out, StandardCharsets.US_ASCII), 32 * 1024);
            for (String domain : blocked) {
                bytes += 7L + domain.length(); // "block " + ASCII domain + LF
                if (bytes > limit) throw new IOException("Managed blocklist is too large for root relay.");
                writer.write("block ");
                writer.write(domain);
                writer.write('\n');
            }
            for (String domain : allowed) {
                bytes += 7L + domain.length(); // "allow " + ASCII domain + LF
                if (bytes > limit) throw new IOException("Managed allowlist is too large for root relay.");
                writer.write("allow ");
                writer.write(domain);
                writer.write('\n');
            }
            writer.flush();
        }

        String explain(String domain) {
            String name = normalize(domain);
            if (!validDomain(name)) return "INVALID DOMAIN — plain DNS name required.";
            if (!enabled) return "FILTER OFF — no rules applied in this preview.";
            for (String exception : allowed) {
                if (matches(name, exception)) return "ALLOWLIST · " + exception;
            }
            for (String blockedDomain : blocked) {
                if (matches(name, blockedDomain)) return "BLOCKLIST · " + blockedDomain;
            }
            return "NO MATCH — this local policy would forward the domain.";
        }

        boolean shouldBlock(String domain) {
            if (!enabled) return false;
            String name = normalize(domain);
            for (String exception : allowed) if (matches(name, exception)) return false;
            for (String blockedDomain : blocked) if (matches(name, blockedDomain)) return true;
            return false;
        }
    }

    static Config compile(boolean enabled, String customBlocks, String exceptions) {
        if (!enabled) return new Config(false, Collections.emptyList(), Collections.emptyList());
        LinkedHashSet<String> blocked = new LinkedHashSet<>(BUILT_INS);
        blocked.addAll(parseDomains(customBlocks));
        List<String> allowed = parseDomains(exceptions);
        return new Config(true, Collections.unmodifiableList(new ArrayList<>(blocked)),
                Collections.unmodifiableList(allowed));
    }

    /**
     * Fold an explicitly imported offline snapshot into the same deterministic
     * suffix policy. Missing snapshot means the old narrow built-ins apply.
     * Malformed saved snapshots refuse activation instead of silently omitting
     * some rules or falling back to a weaker filter.
     */
    static Config compileWithManaged(boolean enabled, String customBlocks,
            String exceptions, File appFilesDir) throws IOException {
        Config baseline = compile(enabled, customBlocks, exceptions);
        if (!enabled) return baseline;
        RootBlocklistStore.Snapshot imported = RootBlocklistStore.current(appFilesDir);
        if (imported == null) return baseline;
        LinkedHashSet<String> merged = new LinkedHashSet<>(baseline.blocked);
        merged.addAll(imported.domains);
        return new Config(true,
                Collections.unmodifiableList(new ArrayList<>(merged)),
                baseline.allowed);
    }

    private static List<String> parseDomains(String lines) {
        Set<String> parsed = new LinkedHashSet<>();
        if (lines == null || lines.trim().isEmpty()) return new ArrayList<>();
        if (lines.length() > 24_000) throw new IllegalArgumentException("Tracker list is too large.");
        for (String line : lines.split("\\r?\\n", -1)) {
            String value = line.trim();
            if (value.isEmpty()) continue;
            if (parsed.size() >= 128) throw new IllegalArgumentException("Maximum 128 custom domains.");
            value = normalize(value);
            if (!validDomain(value) || value.endsWith(".local")
                    || value.endsWith(".internal") || value.endsWith(".arpa")) {
                throw new IllegalArgumentException("Use plain domain names only; no wildcard, IP, URL or local suffix.");
            }
            parsed.add(value);
        }
        return new ArrayList<>(parsed);
    }

    static String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    static boolean validDomain(String value) {
        // Same ASCII label rules as the original regex implementation, without
        // compiling ICU regexes or allocating a label array for every domain.
        int length=value.length();
        if(length==0||length>253)return false;
        int label=0,dots=0;boolean numeric=true;
        for(int i=0;i<length;i++){
            char c=value.charAt(i);
            if(c=='.'){
                if(label==0||value.charAt(i-1)=='-')return false;
                label=0;dots++;continue;
            }
            boolean digit=c>='0'&&c<='9';
            if(!digit&&!(c>='a'&&c<='z')&&c!='-')return false;
            if(label==0&&c=='-')return false;
            if(++label>63)return false;
            if(!digit)numeric=false;
        }
        return label>0&&dots>0&&value.charAt(length-1)!='-'&&!(numeric&&dots==3);
    }

    private static boolean matches(String name, String suffix) {
        return name.equals(suffix) || name.endsWith("." + suffix);
    }
}
