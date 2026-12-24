package secondopinion;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class Main {
    public static void main(String[] args) throws Exception {
        if (args.length == 0) { usage(); return; }
        Args a = new Args(args);
        switch (args[0]) {
            case "check" -> System.exit(check(a));
            case "forge" -> Forge.main(a);
            case "damage" -> Damage.main(a);
            case "diff" -> System.exit(Diff.main(a));
            case "inspect" -> System.exit(Inspect.main(a));
            default -> usage();
        }
    }

    static void usage() {
        System.out.println("""
            second-opinion: an independent checker for post-quantum RPKI experiments

              check   --tal FILE [--tal FILE ...] (--cache DIR | --map URI=DIR ...) [--at TIME]
                      [--suites a,b] [--mixing none|ca|any] [--vrps FILE] [--aspas FILE] [--report FILE] [--threads N]
              forge   --out DIR [--shape tiny|public] [--scale X] [--seed N] --suite NAME
                      [--ta-suite N=NAME] [--subtree-suite N=NAME] [--rsa-ee-pool N] [--object-days N] [--at TIME]
              damage  --out DIR --suite NAME [--ta-suite NAME] [--case NAME] [--at TIME]
              diff    name=A.csv name=B.csv [name=C.csv ...] [--aspas]
              inspect FILE --issuer CERT

            Suites: rsa, ml-dsa-44, ml-dsa-65, ml-dsa-87, composite-mldsa65-p256
            """);
    }

    /** Minimal --key value parser; repeated keys collect. */
    static final class Args {
        final Map<String, List<String>> opts = new LinkedHashMap<>();
        final List<String> rest = new ArrayList<>();
        Args(String[] a) {
            for (int i = 1; i < a.length; i++) {
                if (a[i].startsWith("--")) {
                    String k = a[i].substring(2);
                    String v = i + 1 < a.length && !a[i + 1].startsWith("--") ? a[++i] : "true";
                    opts.computeIfAbsent(k, x -> new ArrayList<>()).add(v);
                } else rest.add(a[i]);
            }
        }
        String get(String k, String def) { List<String> l = opts.get(k); return l == null ? def : l.get(l.size() - 1); }
        String need(String k) { String v = get(k, null); if (v == null) throw new IllegalArgumentException("missing --" + k); return v; }
        List<String> all(String k) { return opts.getOrDefault(k, List.of()); }
        boolean has(String k) { return opts.containsKey(k); }
    }

    static EnumSet<Suite> suites(String list) {
        EnumSet<Suite> s = EnumSet.noneOf(Suite.class);
        for (String l : list.split(",")) s.add(Suite.byLabel(l.strip()));
        return s;
    }

    static int check(Args a) throws Exception {
        Store store = new Store();
        for (String m : a.all("map")) {
            int eq = m.lastIndexOf('=');
            store.map(m.substring(0, eq), Path.of(m.substring(eq + 1)).toAbsolutePath());
        }
        if (a.has("cache")) store.cache(Path.of(a.need("cache")).toAbsolutePath());
        Validator.Options o = new Validator.Options();
        if (a.has("at")) o.now = Instant.parse(a.need("at"));
        if (a.has("suites")) o.allowed = suites(a.need("suites"));
        o.mixing = Validator.Mixing.valueOf(a.get("mixing", "ca").toUpperCase());
        if (a.has("threads")) o.threads = Integer.parseInt(a.need("threads"));
        List<Tal> tals = new ArrayList<>();
        for (String t : a.all("tal")) tals.add(Tal.read(Path.of(t)));
        if (tals.isEmpty()) throw new IllegalArgumentException("missing --tal");
        Validator.Result r = new Validator(store, o).run(tals);

        if (a.has("vrps")) {
            StringBuilder b = new StringBuilder("ASN,IP Prefix,Max Length\n");
            for (Payloads.Vrp v : r.sortedVrps()) b.append(v.csv()).append('\n');
            Files.writeString(Path.of(a.need("vrps")), b, StandardCharsets.US_ASCII);
        }
        if (a.has("aspas")) {
            StringBuilder b = new StringBuilder("Customer ASN,Providers\n");
            for (String line : new java.util.TreeSet<>(r.aspas)) b.append(line).append('\n');
            Files.writeString(Path.of(a.need("aspas")), b, StandardCharsets.US_ASCII);
        }
        Map<String, Object> rep = report(r, o);
        if (a.has("report")) Files.writeString(Path.of(a.need("report")), Json.write(rep));
        Map<String, Object> brief = new LinkedHashMap<>(rep);
        List<?> f = (List<?>) brief.get("findings");
        if (f.size() > 20 && !a.has("all-findings")) { brief.put("findings", f.subList(0, 20)); brief.put("findings_truncated", f.size() - 20); }
        System.out.print(Json.write(brief));
        return r.trustAnchorOk ? 0 : 1;
    }

    static Map<String, Object> report(Validator.Result r, Validator.Options o) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("checker", "second-opinion 0.1.0");
        m.put("crypto", "Bouncy Castle " + Crypto.BC.getVersionStr());
        m.put("validation_time", o.now.toString());
        List<String> allowed = new ArrayList<>();
        for (Suite s : o.allowed) allowed.add(s.label);
        m.put("suites_allowed", allowed);
        m.put("mixing", o.mixing.name().toLowerCase());
        m.put("trust_anchor_ok", r.trustAnchorOk);
        m.put("vrps", r.vrps.size());
        m.put("aspas", r.aspas.size());
        m.put("publication_points_ok", r.pointsOk.sum());
        m.put("publication_points_failed", r.pointsFailed.sum());
        m.put("accepted", r.totals(r.accepted));
        m.put("rejected", r.totals(r.rejected));
        Map<String, Object> cas = new LinkedHashMap<>(), ver = new LinkedHashMap<>();
        for (Suite s : Suite.values()) {
            if (r.casBySuite.get(s).sum() > 0) cas.put(s.label, r.casBySuite.get(s).sum());
            if (r.counters.count(s) > 0) ver.put(s.label, r.counters.count(s));
        }
        m.put("cas_by_key_suite", cas);
        m.put("mixed_links", r.mixedLinks.sum());
        m.put("signature_checks", ver);
        m.put("files_read", r.filesRead);
        m.put("bytes_read", r.bytesRead);
        m.put("wall_ms", r.wallMillis);
        m.put("peak_heap_mb", r.peakHeapBytes >> 20);
        List<Object> fs = new ArrayList<>();
        for (Validator.Finding f : r.sortedFindings()) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("uri", f.uri()); x.put("kind", f.kind()); x.put("code", f.code());
            if (!f.detail().isEmpty()) x.put("detail", f.detail());
            fs.add(x);
        }
        m.put("findings", fs);
        return m;
    }
}
