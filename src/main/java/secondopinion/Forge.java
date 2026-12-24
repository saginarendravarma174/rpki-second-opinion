package secondopinion;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.RecursiveAction;
import java.util.concurrent.atomic.LongAdder;
import java.util.stream.IntStream;

/**
 * Generates a practice RPKI: trust anchors, certificate authorities, manifests,
 * CRLs, ROAs and ASPAs, all really signed, under whichever suite is asked for.
 *
 * The tree's shape is drawn from a seed, so the same seed gives the same
 * authorities and the same route approvals under every suite. Only the keys
 * and signatures differ between runs.
 */
public final class Forge {

    public static final String HOST = "rsync://rpki.test.invalid/";

    /** One authority in the planned tree. */
    public static final class Node {
        String id;                 // also its directory and file stem
        int ta, depth;
        Suite suite;
        List<Node> children = new ArrayList<>();
        int roas, revoked;
        boolean aspa;
        boolean asInherit;
        boolean dead;              // the damage cases mark authorities whose routes must not come out
        long asn;                  // the AS this authority's ROAs name
        Resources.Prefix v4, v6;   // null when the authority has none of that family
        long seed;
        // filled while generating
        String dir() { return HOST + "repo/ta" + ta + "/" + (depth == 0 ? "" : id + "/"); }
    }

    public static final class Plan {
        public List<Node> tas = new ArrayList<>();
        public Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        public int caDays = 365, objectDays = 7;
        public int rsaEePool = 0;   // >0: reuse this many RSA keys for one-time certificates (speed; sizes are unchanged)
    }

    public static final class Stats {
        public final Map<String, LongAdder> count = new ConcurrentHashMap<>(), bytes = new ConcurrentHashMap<>();
        public final java.util.Set<Payloads.Vrp> vrps = ConcurrentHashMap.newKeySet();
        public final LongAdder aspas = new LongAdder();
        public final java.util.Set<String> aspaLines = java.util.concurrent.ConcurrentHashMap.newKeySet();
        void add(String type, int n) { count.computeIfAbsent(type, k -> new LongAdder()).increment(); bytes.computeIfAbsent(type, k -> new LongAdder()).add(n); }
    }

    // ---- planning the shape --------------------------------------------------------------------

    /**
     * A shape modelled on the public RPKI as profiled in the pqc-rpki-lab public cache snapshot
     * (27 July 2026): five trust anchors, about 53,600 CA certificates, 383,000 ROAs, 2,550 ASPAs,
     * a median of one ROA per authority and a long tail. {@code scale} shrinks everything evenly.
     */
    public static Plan publicShape(double scale, long seed, Suite base) {
        Plan p = new Plan();
        Random r = new Random(seed);
        int members = Math.max(5, (int) Math.round(51_800 * scale));
        int roas = Math.max(5, (int) Math.round(383_205 * scale));
        int aspas = (int) Math.round(2_552 * scale);
        double[] share = {0.42, 0.22, 0.16, 0.14, 0.06};
        List<Node> withRoas = new ArrayList<>();
        int seq = 0;
        for (int t = 0; t < 5; t++) {
            Node ta = node("ta" + t, t, 0, base, r);
            ta.v4 = new Resources.Prefix(4, BigInteger.ZERO, 0);
            ta.v6 = new Resources.Prefix(6, BigInteger.ZERO, 0);
            Node prod = node("p" + t, t, 1, base, r);
            prod.v4 = new Resources.Prefix(4, BigInteger.valueOf(t + 1L).shiftLeft(28), 4);
            prod.v6 = new Resources.Prefix(6, BigInteger.valueOf(0x20 + t).shiftLeft(120), 8);
            prod.asn = 1_000_000L * (t + 1);
            ta.children.add(prod);
            int n = Math.max(1, (int) Math.round(members * share[t]));
            for (int k = 0; k < n; k++) {
                Node m = node("m" + Integer.toHexString(seq++), t, 2, base, r);
                m.v4 = new Resources.Prefix(4, prod.v4.address().add(BigInteger.valueOf(k).shiftLeft(8)), 24);
                m.v6 = new Resources.Prefix(6, prod.v6.address().add(BigInteger.valueOf(k).shiftLeft(96)), 32);
                m.asn = prod.asn + 1 + k;
                prod.children.add(m);
                withRoas.add(m);
                if (r.nextDouble() < 0.03) {
                    int kids = 1 + r.nextInt(4);
                    for (int j = 0; j < kids; j++) {
                        Node s = node("s" + Integer.toHexString(seq++), t, 3, base, r);
                        s.v6 = new Resources.Prefix(6, m.v6.address().add(BigInteger.valueOf(j + 1L).shiftLeft(88)), 40);
                        s.asInherit = true; s.asn = m.asn;
                        m.children.add(s);
                        withRoas.add(s);
                        if (r.nextDouble() < 0.1) {
                            Node g = node("g" + Integer.toHexString(seq++), t, 4, base, r);
                            g.v6 = new Resources.Prefix(6, s.v6.address().add(BigInteger.valueOf(1).shiftLeft(80)), 48);
                            g.asInherit = true; g.asn = m.asn;
                            s.children.add(g);
                            withRoas.add(g);
                        }
                    }
                }
            }
            prod.revoked = Math.min(30_000, n / 2);
            p.tas.add(ta);
        }
        // Long-tailed ROA counts: most authorities have one, a few have thousands.
        double[] raw = new double[withRoas.size()];
        for (int i = 0; i < raw.length; i++) raw[i] = Math.min(Math.pow(1 - r.nextDouble(), -1 / 1.05), 30_000);
        double lo = 0, hi = 50;
        for (int it = 0; it < 60; it++) {
            double c = (lo + hi) / 2; long sum = 0;
            for (double x : raw) sum += Math.max(1, Math.round(x * c));
            if (sum > roas) hi = c; else lo = c;
        }
        for (int i = 0; i < raw.length; i++) {
            Node n = withRoas.get(i);
            int cap = n.depth == 2 ? 30_000 : n.depth == 3 ? 120 : 100;
            n.roas = (int) Math.min(cap, Math.max(1, Math.round(raw[i] * lo)));
            if (r.nextDouble() < 0.02) n.revoked = 1 + r.nextInt(20);
        }
        List<Node> aspaPick = new ArrayList<>();
        for (Node n : withRoas) if (n.depth == 2) aspaPick.add(n);
        Collections.shuffle(aspaPick, r);
        for (int i = 0; i < Math.min(aspas, aspaPick.size()); i++) aspaPick.get(i).aspa = true;
        return p;
    }

    /** A tiny tree for the damage cases and tests: one trust anchor, one authority below it, three ROAs. */
    public static Plan tiny(Suite taSuite, Suite childSuite) {
        Plan p = new Plan();
        Random r = new Random(7);
        Node ta = node("ta0", 0, 0, taSuite, r);
        ta.v4 = new Resources.Prefix(4, BigInteger.ZERO, 0);
        ta.v6 = new Resources.Prefix(6, BigInteger.ZERO, 0);
        Node m = node("m0", 0, 2, childSuite, r);
        m.v4 = Resources.parsePrefix("192.0.2.0/24");
        m.v6 = Resources.parsePrefix("2001:db8::/32");
        m.asn = 64496; m.roas = 3; m.aspa = true;
        Node s = node("s0", 0, 3, childSuite, r);
        s.v6 = Resources.parsePrefix("2001:db8:100::/40");
        s.asInherit = true; s.asn = 64496; s.roas = 2;
        m.children.add(s);
        ta.children.add(m);
        p.tas.add(ta);
        return p;
    }

    static Node node(String id, int ta, int depth, Suite suite, Random r) {
        Node n = new Node();
        n.id = id; n.ta = ta; n.depth = depth; n.suite = suite; n.seed = r.nextLong();
        return n;
    }

    /** Switch an authority and everything under it to another suite. */
    public static void switchSubtree(Node n, Suite to) {
        n.suite = to;
        for (Node c : n.children) switchSubtree(c, to);
    }

    public static void kill(Node n) { n.dead = true; for (Node c : n.children) kill(c); }

    public static int countNodes(Node n) { int c = 1; for (Node k : n.children) c += countNodes(k); return c; }

    // ---- generating ----------------------------------------------------------------------------

    private final Plan plan;
    private final Path out;
    public final Stats stats = new Stats();
    /** Named faults: object address (or "*:kind") to fault flags. Used by the damage cases. */
    public final Map<String, Map<String, Object>> faults = new ConcurrentHashMap<>();
    private Make.Key[] rsaPool;
    private final Instant notBefore, caNotAfter, objNotAfter;

    public Forge(Plan plan, Path out) {
        this.plan = plan; this.out = out;
        notBefore = plan.now.minus(1, ChronoUnit.HOURS);
        caNotAfter = plan.now.plus(plan.caDays, ChronoUnit.DAYS);
        objNotAfter = plan.now.plus(plan.objectDays, ChronoUnit.DAYS);
    }

    private Map<String, Object> fault(String uri) { return faults.getOrDefault(uri, Map.of()); }

    private Make.Key eeKey(Suite s, int i) {
        if (s == Suite.RSA && rsaPool != null) return rsaPool[Math.floorMod(i, rsaPool.length)];
        return Make.key(s);
    }

    public void run(int threads) throws IOException {
        if (plan.rsaEePool > 0) rsaPool = IntStream.range(0, plan.rsaEePool).parallel().mapToObj(i -> Make.key(Suite.RSA)).toArray(Make.Key[]::new);
        Files.createDirectories(out.resolve("tals"));
        ForkJoinPool pool = new ForkJoinPool(Math.max(1, threads));
        try {
            pool.invoke(new RecursiveAction() {
                @Override protected void compute() {
                    List<RecursiveAction> jobs = new ArrayList<>();
                    for (Node ta : plan.tas) jobs.add(new RecursiveAction() { @Override protected void compute() { trustAnchor(ta); } });
                    invokeAll(jobs);
                }
            });
        } finally { pool.shutdown(); }
        StringBuilder b = new StringBuilder("ASN,IP Prefix,Max Length\n");
        List<Payloads.Vrp> l = new ArrayList<>(stats.vrps);
        Collections.sort(l);
        for (Payloads.Vrp v : l) b.append(v.csv()).append('\n');
        Files.writeString(out.resolve("expected-vrps.csv"), b, StandardCharsets.US_ASCII);
        StringBuilder ab = new StringBuilder("Customer ASN,Providers\n");
        for (String line : new java.util.TreeSet<>(stats.aspaLines)) ab.append(line).append('\n');
        Files.writeString(out.resolve("expected-aspas.csv"), ab, StandardCharsets.US_ASCII);
    }

    private void write(String uri, byte[] data, String type) {
        try {
            Path p = out.resolve("cache").resolve(uri.substring("rsync://".length()));
            Files.createDirectories(p.getParent());
            Files.write(p, data);
            stats.add(type, data.length);
        } catch (IOException e) { throw new IllegalStateException(e); }
    }

    private void trustAnchor(Node ta) {
        Make.Key key = Make.key(ta.suite);
        String certUri = HOST + "ta/" + ta.id + ".cer";
        Make.CertSpec c = new Make.CertSpec();
        c.issuerCn = c.subjectCn = ta.id;
        c.notBefore = notBefore; c.notAfter = caNotAfter;
        c.subject = key; c.ca = true;
        c.caRepository = ta.dir(); c.manifestUri = ta.dir() + ta.id + ".mft";
        c.ipExt = Resources.encodeIp(List.of(ta.v4, ta.v6), false);
        c.asExt = Resources.encodeAs(List.of(new long[] {0, 4294967295L}), false);
        c.fault = fault(certUri);
        byte[] cert = Make.cert(c, key);
        write(certUri, cert, "cer");
        try {
            // rpki-client keeps trust anchor certificates under ta/<locator name>/ in its cache.
            Path copy = out.resolve("cache/ta/" + ta.id + "/" + ta.id + ".cer");
            Files.createDirectories(copy.getParent());
            Files.write(copy, cert);
            String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(key.spki);
            Files.writeString(out.resolve("tals").resolve(ta.id + ".tal"), certUri + "\n\n" + b64 + "\n");
        } catch (IOException e) { throw new IllegalStateException(e); }
        point(ta, key, certUri);
    }

    /** Publish everything one authority signs, then go on to the authorities below it. */
    private void point(Node n, Make.Key key, String myCertUri) {
        String dir = n.dir(), crlUri = dir + n.id + ".crl", mftUri = dir + n.id + ".mft";
        Map<String, byte[]> hashes = new ConcurrentHashMap<>();
        Random r = new Random(n.seed);

        // Certificates for the authorities below.
        Make.Key[] childKeys = new Make.Key[n.children.size()];
        IntStream.range(0, childKeys.length).parallel().forEach(i -> {
            Node ch = n.children.get(i);
            childKeys[i] = Make.key(ch.suite);
            String uri = dir + ch.id + ".cer";
            Make.CertSpec c = new Make.CertSpec();
            c.issuerCn = n.id; c.subjectCn = ch.id;
            c.notBefore = notBefore; c.notAfter = caNotAfter;
            c.subject = childKeys[i]; c.issuerSki = key.ski; c.ca = true;
            c.crlUri = crlUri; c.caIssuers = myCertUri;
            c.caRepository = ch.dir(); c.manifestUri = ch.dir() + ch.id + ".mft";
            List<Resources.Prefix> ps = new ArrayList<>();
            if (ch.v4 != null) ps.add(ch.v4);
            if (ch.v6 != null) ps.add(ch.v6);
            c.fault = fault(uri);
            if (c.fault.containsKey("resources-exceed")) ps.add(Resources.parsePrefix("198.51.100.0/24"));
            c.ipExt = Resources.encodeIp(ps, false);
            c.asExt = ch.asInherit ? Resources.encodeAs(null, true)
                    : ch.depth == 1 ? Resources.encodeAs(List.of(new long[] {ch.asn, ch.asn + 999_999}), false)
                    : Resources.encodeAs(List.of(new long[] {ch.asn, ch.asn}), false);
            if (c.fault.containsKey("expired")) { c.notBefore = plan.now.minus(30, ChronoUnit.DAYS); c.notAfter = plan.now.minus(1, ChronoUnit.DAYS); }
            byte[] cert = Make.cert(c, key);
            write(uri, cert, "cer");
            hashes.put(ch.id + ".cer", Crypto.sha256(cert));
            if (c.fault.containsKey("revoked")) revokeExtra.computeIfAbsent(crlUri, k -> Collections.synchronizedList(new ArrayList<>())).add(c.serial);
        });

        // ROAs. Each takes the next free slots in the authority's address space; slots never touch.
        int[] start = new int[n.roas + 1];
        int[] cnt = new int[n.roas];
        for (int i = 0; i < n.roas; i++) {
            cnt[i] = r.nextDouble() < 0.03 ? 2 + r.nextInt(12) : 1;
            start[i + 1] = start[i] + cnt[i];
        }
        IntStream.range(0, n.roas).parallel().forEach(i -> {
            String name = "r" + i + ".roa", uri = dir + name;
            Map<String, Object> f = fault(uri);
            List<Payloads.Vrp> vrps = new ArrayList<>();
            for (int j = 0; j < cnt[i]; j++) {
                int slot = start[i] + j;
                int sub = n.v6.length() <= 32 ? 48 : n.v6.length() + 8 + 1;
                BigInteger a = n.v6.address().add(BigInteger.valueOf(2L * slot + 2).shiftLeft(128 - sub));
                if (2L * slot + 2 < (1L << (sub - n.v6.length()))) vrps.add(new Payloads.Vrp(n.asn, new Resources.Prefix(6, a, sub), j == 0 && i % 5 == 0 ? Math.min(sub + 8, 64) : sub));
            }
            if (n.v4 != null && n.v4.length() == 24 && i < 4) vrps.add(new Payloads.Vrp(n.asn, new Resources.Prefix(4, n.v4.address().add(BigInteger.valueOf(i * 64L)), 27), 27));
            if (vrps.isEmpty()) return;
            List<Resources.Prefix> eePrefixes = new ArrayList<>(Make.prefixes(vrps));
            byte[] content = Make.roaContent(n.asn, vrps);
            if (f.containsKey("roa-prefix-outside")) content = Make.roaContent(n.asn, List.of(new Payloads.Vrp(n.asn, Resources.parsePrefix("203.0.113.0/24"), 24)));
            Make.Key ee = f.containsKey("ee-rsa") ? Make.key(Suite.RSA) : eeKey(n.suite, i);
            byte[] obj = object(n, key, myCertUri, crlUri, uri, Oids.CT_ROA, content, ee, Resources.encodeIp(eePrefixes, false), null, f);
            write(uri, obj, "roa");
            hashes.put(name, Crypto.sha256(obj));
            if (!n.dead && !f.containsKey("expect-rejected")) stats.vrps.addAll(vrps);
        });

        if (n.aspa) {
            String name = "a0.asa", uri = dir + name;
            List<Long> providers = new ArrayList<>();
            for (int i = 0; i < 2 + r.nextInt(4); i++) providers.add(2_000_000_000L + 1000L * i + r.nextInt(999));
            byte[] obj = object(n, key, myCertUri, crlUri, uri, Oids.CT_ASPA, Make.aspaContent(n.asn, providers), eeKey(n.suite, -1),
                    null, Resources.encodeAs(List.of(new long[] {n.asn, n.asn}), false), fault(uri));
            write(uri, obj, "asa");
            hashes.put(name, Crypto.sha256(obj));
            if (!n.dead) { stats.aspas.increment(); List<Long> sorted = new ArrayList<>(providers); Collections.sort(sorted); stats.aspaLines.add(Payloads.aspaCsv(n.asn, sorted)); }
        }

        // CRL.
        Map<String, Object> pf = fault(mftUri);
        List<BigInteger> revoked = new ArrayList<>();
        for (int i = 0; i < n.revoked; i++) revoked.add(Make.serial());
        revoked.addAll(revokeExtra.getOrDefault(crlUri, List.of()));
        Collections.sort(revoked);
        Instant crlNext = fault(crlUri).containsKey("stale") ? plan.now.minus(1, ChronoUnit.HOURS) : objNotAfter;
        byte[] crl = Make.crl(n.id, key, notBefore, crlNext, BigInteger.valueOf(1 + r.nextInt(5000)), revoked, fault(crlUri));
        write(crlUri, crl, "crl");
        hashes.put(n.id + ".crl", Crypto.sha256(crl));

        // Manifest, last, over everything above.
        Map<String, byte[]> sorted = new TreeMap<>(hashes);
        if (pf.containsKey("hash-mismatch")) sorted.put(sorted.keySet().stream().filter(k -> k.endsWith(".roa")).findFirst().orElseThrow(), new byte[32]);
        if (pf.containsKey("file-missing")) sorted.put("zz-absent.roa", new byte[32]);
        Instant mftNext = pf.containsKey("stale") ? plan.now.minus(1, ChronoUnit.HOURS) : objNotAfter;
        Instant mftThis = pf.containsKey("stale") ? plan.now.minus(8, ChronoUnit.DAYS) : notBefore;
        byte[] content = Make.manifestContent(BigInteger.valueOf(1 + r.nextInt(100000)), mftThis, mftNext, sorted);
        byte[] mft = object(n, key, myCertUri, crlUri, mftUri, Oids.CT_MANIFEST, content, eeKey(n.suite, -2),
                Resources.encodeIp(null, true), Resources.encodeAs(null, true), pf);
        write(mftUri, mft, "mft");

        List<RecursiveAction> jobs = new ArrayList<>();
        for (int i = 0; i < childKeys.length; i++) {
            Node ch = n.children.get(i); Make.Key k = childKeys[i];
            jobs.add(new RecursiveAction() { @Override protected void compute() { point(ch, k, dir + ch.id + ".cer"); } });
        }
        RecursiveAction.invokeAll(jobs);
    }

    private final Map<String, List<BigInteger>> revokeExtra = new ConcurrentHashMap<>();

    /** A signed object with its one-time certificate. */
    private byte[] object(Node n, Make.Key caKey, String caCertUri, String crlUri, String uri, org.bouncycastle.asn1.ASN1ObjectIdentifier type,
                          byte[] content, Make.Key ee, byte[] ipExt, byte[] asExt, Map<String, Object> f) {
        Make.CertSpec c = new Make.CertSpec();
        c.issuerCn = n.id;
        c.subjectCn = Crypto.hex(ee.ski).substring(0, 20);
        c.notBefore = notBefore; c.notAfter = objNotAfter;
        if (f.containsKey("stale")) { c.notBefore = plan.now.minus(8, ChronoUnit.DAYS); c.notAfter = plan.now.plus(1, ChronoUnit.DAYS); }
        if (f.containsKey("ee-expired")) { c.notBefore = plan.now.minus(8, ChronoUnit.DAYS); c.notAfter = plan.now.minus(1, ChronoUnit.HOURS); }
        c.subject = ee; c.issuerSki = caKey.ski;
        c.crlUri = crlUri; c.caIssuers = caCertUri; c.signedObjectUri = uri;
        c.ipExt = ipExt; c.asExt = asExt;
        c.fault = prefixed(f, "ee-");
        byte[] cert = Make.cert(c, caKey);
        if (f.containsKey("ee-revoked")) revokeExtra.computeIfAbsent(crlUri, k -> Collections.synchronizedList(new ArrayList<>())).add(c.serial);
        return Make.signedObject(type, content, ee, cert, plan.now, prefixed(f, "cms-"));
    }

    /** Faults named "ee-x" apply to the one-time certificate as "x"; "cms-x" stay as they are, plus bare signature faults as "sig-x". */
    private static Map<String, Object> prefixed(Map<String, Object> f, String prefix) {
        if (f.isEmpty()) return f;
        Map<String, Object> m = new LinkedHashMap<>();
        for (String k : f.keySet()) {
            if (!k.startsWith(prefix)) continue;
            m.put(k, true);
            String rest = k.substring(prefix.length());
            if (prefix.equals("ee-") || rest.startsWith("sig-")) m.put(rest, true);
        }
        return m;
    }

    // ---- command line --------------------------------------------------------------------------

    static void main(Main.Args a) throws Exception {
        Suite base = Suite.byLabel(a.get("suite", "rsa"));
        Plan plan;
        String shape = a.get("shape", "public");
        if (shape.equals("tiny")) plan = tiny(base, base);
        else plan = publicShape(Double.parseDouble(a.get("scale", "0.01")), Long.parseLong(a.get("seed", "1")), base);
        for (String s : a.all("ta-suite")) { String[] kv = s.split("="); switchSubtree(plan.tas.get(Integer.parseInt(kv[0])), Suite.byLabel(kv[1])); }
        for (String s : a.all("subtree-suite")) { String[] kv = s.split("="); switchSubtree(plan.tas.get(Integer.parseInt(kv[0])).children.get(0), Suite.byLabel(kv[1])); }
        if (a.has("at")) plan.now = Instant.parse(a.need("at"));
        plan.rsaEePool = Integer.parseInt(a.get("rsa-ee-pool", "0"));
        plan.objectDays = Integer.parseInt(a.get("object-days", "7"));
        Path out = Path.of(a.need("out"));
        Forge f = new Forge(plan, out);
        long t0 = System.nanoTime();
        f.run(Integer.parseInt(a.get("threads", String.valueOf(Runtime.getRuntime().availableProcessors()))));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("generator", "second-opinion 0.1.0, Bouncy Castle " + Crypto.BC.getVersionStr());
        m.put("shape", shape); m.put("scale", a.get("scale", shape.equals("tiny") ? "-" : "0.01")); m.put("seed", a.get("seed", "1"));
        m.put("base_suite", base.label);
        m.put("ta_suite", a.all("ta-suite")); m.put("subtree_suite", a.all("subtree-suite"));
        m.put("valid_from", f.notBefore.toString()); m.put("objects_valid_until", f.objNotAfter.toString());
        m.put("check_at", plan.now.toString());
        Map<String, Object> counts = new TreeMap<>(), bytes = new TreeMap<>();
        long total = 0, files = 0;
        for (String k : f.stats.count.keySet()) { counts.put(k, f.stats.count.get(k).sum()); bytes.put(k, f.stats.bytes.get(k).sum()); total += f.stats.bytes.get(k).sum(); files += f.stats.count.get(k).sum(); }
        m.put("objects", counts); m.put("bytes", bytes); m.put("total_objects", files); m.put("total_bytes", total);
        m.put("expected_vrps", f.stats.vrps.size()); m.put("expected_aspas", f.stats.aspas.sum());
        m.put("rsa_ee_key_pool", plan.rsaEePool);
        m.put("wall_seconds", (System.nanoTime() - t0) / 1_000_000_000.0);
        Files.writeString(out.resolve("summary.json"), Json.write(m));
        System.out.print(Json.write(m));
    }
}
