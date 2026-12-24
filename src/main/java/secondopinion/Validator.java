package secondopinion;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.RecursiveAction;
import java.util.concurrent.atomic.LongAdder;

/**
 * Walks a tree of RPKI objects from a trust anchor downwards and decides which
 * route approvals (VRPs) are valid.
 *
 * Rules followed: RFC 6487 (certificates), RFC 6488 and RFC 9589 (signed
 * objects), RFC 9286 (manifests: any missing or altered file fails the whole
 * publication point), RFC 9582 (ROAs), and for the newer signature suites the
 * experimental encodings in draft-ietf-sidrops-pqc-rpki-00.
 */
public final class Validator {

    /** May a certificate hold a different kind of key from the one that signed it? */
    public enum Mixing { NONE, CA, ANY }

    public static final class Options {
        public Instant now = Instant.now();
        public EnumSet<Suite> allowed = EnumSet.allOf(Suite.class);
        public Mixing mixing = Mixing.CA;
        public int maxDepth = 32;
        public int maxManifestEntries = 100_000;
        public int threads = Runtime.getRuntime().availableProcessors();
    }

    public record Finding(String uri, String kind, String code, String detail) implements Comparable<Finding> {
        @Override public int compareTo(Finding o) { int c = uri.compareTo(o.uri); return c != 0 ? c : code.compareTo(o.code); }
    }

    public static final class Result {
        public final Set<Payloads.Vrp> vrps = ConcurrentHashMap.newKeySet();
        public final Set<String> aspas = ConcurrentHashMap.newKeySet();
        public final ConcurrentLinkedQueue<Finding> findings = new ConcurrentLinkedQueue<>();
        public final Map<String, LongAdder> accepted = new ConcurrentHashMap<>();
        public final Map<String, LongAdder> rejected = new ConcurrentHashMap<>();
        public final Map<Suite, LongAdder> casBySuite = new EnumMap<>(Suite.class);
        public final LongAdder pointsOk = new LongAdder(), pointsFailed = new LongAdder(), mixedLinks = new LongAdder();
        public final Counters counters = new Counters();
        public boolean trustAnchorOk;
        public long wallMillis, peakHeapBytes, bytesRead, filesRead;
        Result() { for (Suite s : Suite.values()) casBySuite.put(s, new LongAdder()); }
        void ok(String kind) { accepted.computeIfAbsent(kind, k -> new LongAdder()).increment(); }
        void bad(String uri, String kind, Bad b) {
            rejected.computeIfAbsent(kind, k -> new LongAdder()).increment();
            String m = b.getMessage();
            findings.add(new Finding(uri, kind, b.code, m.length() > b.code.length() ? m.substring(b.code.length() + 2) : ""));
        }
        public List<Payloads.Vrp> sortedVrps() { List<Payloads.Vrp> l = new ArrayList<>(vrps); Collections.sort(l); return l; }
        public List<Finding> sortedFindings() { List<Finding> l = new ArrayList<>(findings); Collections.sort(l); return l; }
        public Map<String, Long> totals(Map<String, LongAdder> m) { Map<String, Long> t = new TreeMap<>(); m.forEach((k, v) -> t.put(k, v.sum())); return t; }
    }

    private final Store store;
    private final Options opt;
    private final Result res = new Result();
    /** Each CA key may be reached through one issuer only; this also stops loops. */
    private final Map<String, String> caSeen = new ConcurrentHashMap<>();

    public Validator(Store store, Options opt) { this.store = store; this.opt = opt; }

    public Result run(Tal tal) { return run(List.of(tal)); }

    /** Validate everything under each trust anchor; the answers are merged. */
    public Result run(List<Tal> tals) {
        long t0 = System.nanoTime();
        ForkJoinPool pool = new ForkJoinPool(Math.max(1, opt.threads));
        try {
            List<Walk> roots = new ArrayList<>();
            int okCount = 0;
            for (Tal tal : tals) {
                Cert ta = null;
                Bad last = new Bad("ta.missing", "no trust anchor certificate found at the locator's addresses");
                String uriUsed = tal.uris.get(0);
                for (String uri : tal.uris) {
                    try {
                        byte[] der = store.read(uri);
                        if (der == null) continue;
                        uriUsed = uri;
                        ta = checkTrustAnchor(der, tal);
                        break;
                    } catch (Bad b) { last = b; ta = null; }
                }
                if (ta == null) { res.bad(uriUsed, "trust-anchor", last); continue; }
                if (caSeen.putIfAbsent(Crypto.hex(ta.ski), "") != null) continue;
                okCount++;
                res.ok("trust-anchor");
                res.casBySuite.get(ta.keySuite).increment();
                roots.add(new Walk(ta, ta.resources, 0));
            }
            res.trustAnchorOk = okCount > 0;
            pool.invoke(new RecursiveAction() { @Override protected void compute() { invokeAll(roots); } });
        } finally {
            pool.shutdown();
        }
        res.wallMillis = (System.nanoTime() - t0) / 1_000_000;
        res.bytesRead = store.bytesRead.sum();
        res.filesRead = store.filesRead.sum();
        long peak = 0;
        for (var mp : java.lang.management.ManagementFactory.getMemoryPoolMXBeans())
            if (mp.getType() == java.lang.management.MemoryType.HEAP && mp.getPeakUsage() != null) peak += mp.getPeakUsage().getUsed();
        res.peakHeapBytes = peak;
        return res;
    }

    private Cert checkTrustAnchor(byte[] der, Tal tal) throws Bad {
        Cert ta = Cert.parse(der);
        if (!Arrays.equals(ta.spki, tal.spki)) throw new Bad("ta.key-mismatch", "the certificate does not hold the key named in the locator");
        if (!ta.selfSigned()) throw new Bad("ta.not-self-signed");
        suiteAllowed(ta.keySuite);
        validAt(ta);
        ta.verifySignedBy(ta, res.counters);
        return ta;
    }

    private void suiteAllowed(Suite s) throws Bad {
        if (!opt.allowed.contains(s)) throw new Bad("policy.suite-not-allowed", s.label);
    }

    private void validAt(Cert c) throws Bad {
        if (opt.now.isBefore(c.notBefore)) throw new Bad("cert.not-yet-valid");
        if (opt.now.isAfter(c.notAfter)) throw new Bad("cert.expired");
    }

    /** Checks shared by every certificate issued by {@code ca}; returns the certificate's effective resources. */
    private Resources checkIssued(Cert c, Cert ca, Resources caResources, Crl crl, String crlUri, boolean isCa) throws Bad {
        suiteAllowed(c.keySuite);
        if (c.keySuite != ca.keySuite) {
            if (opt.mixing == Mixing.NONE || (opt.mixing == Mixing.CA && !isCa))
                throw new Bad("policy.mixed-suite", ca.keySuite.label + " issuer, " + c.keySuite.label + " subject");
        }
        if (!Arrays.equals(c.issuerName, ca.subjectName)) throw new Bad("cert.issuer-name");
        if (c.aki == null || !Arrays.equals(c.aki, ca.ski)) throw new Bad("cert.aki-mismatch");
        validAt(c);
        if (c.selfSigned()) throw new Bad("cert.unexpected-self-signed");
        if (!crlUri.equals(c.crlUri)) throw new Bad("cert.crl-address", "does not point at the issuer's current CRL");
        if (crl.revoked.contains(c.serial)) throw new Bad("cert.revoked");
        Resources eff = c.resources.resolve(caResources);
        if (!caResources.contains(eff)) throw new Bad("cert.resources-exceed-issuer");
        c.verifySignedBy(ca, res.counters);
        return eff;
    }

    private final class Walk extends RecursiveAction {
        final Cert ca; final Resources caResources; final int depth;
        Walk(Cert ca, Resources caResources, int depth) { this.ca = ca; this.caResources = caResources; this.depth = depth; }

        @Override protected void compute() {
            List<Walk> children = new ArrayList<>();
            try {
                point(children);
                res.pointsOk.increment();
            } catch (Bad b) {
                res.pointsFailed.increment();
                res.bad(ca.manifestUri, "publication-point", b);
            } catch (RuntimeException | StackOverflowError e) {
                res.pointsFailed.increment();
                res.bad(ca.manifestUri, "publication-point", new Bad("internal.error", e.toString()));
            }
            invokeAll(children);
        }

        private void point(List<Walk> children) throws Bad {
            String base = ca.caRepository.endsWith("/") ? ca.caRepository : ca.caRepository + "/";
            if (!ca.manifestUri.startsWith(base) || ca.manifestUri.indexOf('/', base.length()) >= 0)
                throw new Bad("manifest.location", "the manifest must sit directly in the CA's repository");
            byte[] mftDer = store.read(ca.manifestUri);
            if (mftDer == null) throw new Bad("manifest.missing");
            SignedObject mo = SignedObject.parse(mftDer);
            if (!mo.contentType.equals(Oids.CT_MANIFEST)) throw new Bad("manifest.content-type");
            if (!ca.manifestUri.equals(mo.ee.signedObjectUri)) throw new Bad("manifest.signed-object-address");
            Payloads.Manifest m = Payloads.manifest(mo.content);
            if (opt.now.isBefore(m.thisUpdate)) throw new Bad("manifest.not-yet-valid");
            if (!opt.now.isBefore(m.nextUpdate)) throw new Bad("manifest.stale");
            if (m.files.size() > opt.maxManifestEntries) throw new Bad("manifest.too-many-files", String.valueOf(m.files.size()));
            if (!mo.ee.resources.v4Inherit && mo.ee.resources.v4 != null || !mo.ee.resources.v6Inherit && mo.ee.resources.v6 != null
                    || !mo.ee.resources.asInherit && mo.ee.resources.as != null)
                throw new Bad("manifest.ee-resources", "a manifest's certificate must inherit its resources");

            // The one CRL named by the manifest, which must be the CRL the manifest's own certificate points at.
            String crlName = null;
            for (String n : m.files.keySet()) if (n.endsWith(".crl")) {
                if (crlName != null) throw new Bad("manifest.crl-count", "more than one CRL listed");
                crlName = n;
            }
            if (crlName == null) throw new Bad("manifest.crl-count", "no CRL listed");
            if (!(base + crlName).equals(mo.ee.crlUri)) throw new Bad("manifest.crl-address");

            // RFC 9286 section 6.4: every listed file must be present and match its hash, or nothing here is used.
            Map<String, byte[]> files = new TreeMap<>();
            for (Map.Entry<String, byte[]> e : m.files.entrySet()) {
                byte[] b = store.read(base + e.getKey());
                if (b == null) throw new Bad("manifest.file-missing", e.getKey());
                if (!Arrays.equals(Crypto.sha256(b), e.getValue())) throw new Bad("manifest.hash-mismatch", e.getKey());
                files.put(e.getKey(), b);
            }

            Crl crl = Crl.parse(files.get(crlName));
            crl.verifySignedBy(ca, res.counters);
            if (opt.now.isBefore(crl.thisUpdate)) throw new Bad("crl.not-yet-valid");
            if (!opt.now.isBefore(crl.nextUpdate)) throw new Bad("crl.stale");

            checkIssued(mo.ee, ca, caResources, crl, base + crlName, false);
            mo.verifySignature(res.counters);
            res.ok("manifest");
            res.ok("crl");

            for (Map.Entry<String, byte[]> e : files.entrySet()) {
                String name = e.getKey(), uri = base + name;
                if (name.equals(crlName)) continue;
                String kind = name.endsWith(".cer") ? "certificate" : name.endsWith(".roa") ? "roa" : name.endsWith(".asa") ? "aspa" : "other";
                try {
                    if (name.endsWith(".cer")) certificate(uri, e.getValue(), crl, base + crlName, children);
                    else if (name.endsWith(".roa") || name.endsWith(".asa") || name.endsWith(".gbr") || name.endsWith(".tak") || name.endsWith(".spl"))
                        signedObject(uri, name, e.getValue(), crl, base + crlName);
                    else throw new Bad("object.unknown-type", name);
                    res.ok(kind);
                } catch (Bad b) {
                    res.bad(uri, kind, b);
                } catch (RuntimeException | StackOverflowError x) {
                    res.bad(uri, kind, new Bad("internal.error", x.toString()));
                }
            }
        }

        private void certificate(String uri, byte[] der, Crl crl, String crlUri, List<Walk> children) throws Bad {
            Cert c = Cert.parse(der);
            Resources eff = checkIssued(c, ca, caResources, crl, crlUri, c.ca);
            if (!c.ca) return; // a BGPsec router certificate: checked, nothing below it
            if (depth + 1 > opt.maxDepth) throw new Bad("policy.too-deep");
            String prior = caSeen.putIfAbsent(Crypto.hex(c.ski), uri);
            if (prior != null) throw new Bad("policy.ca-key-reused", "this CA key was already reached through " + (prior.isEmpty() ? "the trust anchor" : prior));
            if (c.keySuite != ca.keySuite) res.mixedLinks.increment();
            res.casBySuite.get(c.keySuite).increment();
            children.add(new Walk(c, eff, depth + 1));
        }

        private void signedObject(String uri, String name, byte[] der, Crl crl, String crlUri) throws Bad {
            SignedObject o = SignedObject.parse(der);
            if (!uri.equals(o.ee.signedObjectUri)) throw new Bad("object.signed-object-address");
            Resources eff = checkIssued(o.ee, ca, caResources, crl, crlUri, false);
            o.verifySignature(res.counters);
            if (name.endsWith(".roa")) {
                if (!o.contentType.equals(Oids.CT_ROA)) throw new Bad("roa.content-type");
                if (o.ee.resources.anyInherit()) throw new Bad("roa.ee-inherits");
                if (o.ee.resources.hasAs()) throw new Bad("roa.ee-has-as");
                Payloads.Roa roa = Payloads.roa(o.content);
                for (Payloads.Vrp v : roa.vrps()) if (!eff.containsPrefix(v.prefix())) throw new Bad("roa.prefix-not-covered", v.prefix().toString());
                res.vrps.addAll(roa.vrps());
            } else if (name.endsWith(".asa")) {
                if (!o.contentType.equals(Oids.CT_ASPA)) throw new Bad("aspa.content-type");
                if (o.ee.resources.hasIp()) throw new Bad("aspa.ee-has-ip");
                if (o.ee.resources.asInherit) throw new Bad("aspa.ee-inherits");
                Payloads.Aspa a = Payloads.aspa(o.content);
                if (!eff.containsAs(a.customer())) throw new Bad("aspa.customer-not-covered");
                res.aspas.add(Payloads.aspaCsv(a.customer(), a.providers()));
            }
        }
    }

}
