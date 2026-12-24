package secondopinion;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds small trees that each contain one deliberate fault, with the answer a
 * correct checker should give. Every tree has one trust anchor ("ta0"), one
 * authority below it ("m0", three ROAs and an ASPA) and one more below that
 * ("s0", two ROAs).
 */
final class Damage {

    /**
     * @param target where the fault goes: roa, mft, crl (all of m0), cacert (m0's certificate), subcert (s0's), or none
     * @param expect what should survive: all, minus-roa (all but the damaged ROA), minus-sub (all but s0's), none
     */
    record Case(String name, String target, String fault, String expect, String why) {}

    static final List<Case> CASES = List.of(
        new Case("clean", "none", "", "all", "nothing is wrong"),
        // --- the signature on a ROA
        new Case("roa-signature-first-part-flipped", "roa", "cms-sig-flip-first", "minus-roa", "one bit changed near the start of the signature (the ML-DSA part of a combined signature)"),
        new Case("roa-signature-last-part-flipped", "roa", "cms-sig-flip-last", "minus-roa", "one bit changed near the end of the signature (the ECDSA part of a combined signature)"),
        new Case("roa-signature-ecdsa-part-removed", "roa", "cms-sig-drop-ecdsa", "minus-roa", "combined signature cut down to its ML-DSA part only"),
        new Case("roa-signature-parts-swapped", "roa", "cms-sig-swap-parts", "minus-roa", "combined signature with ECDSA first and ML-DSA second"),
        new Case("roa-signature-ecdsa-second-form", "roa", "cms-sig-ecdsa-high-s", "all", "the ECDSA part replaced by its mathematically equivalent twin (s becomes n-s); still a valid signature, and the manifest lists the changed file's hash"),
        new Case("roa-content-changed-after-signing", "roa", "cms-content-altered", "minus-roa", "one bit of the ROA's content changed after it was signed"),
        new Case("roa-digest-sha256", "roa", "cms-digest-sha256", "minus-roa", "new-suite object that uses SHA-256 where the draft requires SHA-512"),
        new Case("roa-digest-sha512-with-rsa", "roa", "cms-digest-sha512", "minus-roa", "an RSA-signed object that uses SHA-512 where RFC 7935 requires SHA-256"),
        new Case("roa-digest-parameters-null", "roa", "cms-digest-params-null", "minus-roa", "SHA-512 identifier written with NULL parameters; the draft says they are absent"),
        new Case("roa-signature-parameters-null", "roa", "cms-sigalg-params-null", "minus-roa", "signature algorithm identifier written with NULL parameters"),
        new Case("roa-signature-mislabelled", "roa", "cms-sigalg-other-suite", "minus-roa", "a correct signature whose label names the other new suite (plain ML-DSA-65 on a combined key, or the reverse)"),
        new Case("roa-signing-time-missing", "roa", "cms-no-signing-time", "minus-roa", "no signing-time attribute (required by RFC 9589)"),
        // --- the one-time certificate inside a ROA
        new Case("roa-certificate-signature-first-part-flipped", "roa", "ee-sig-flip-first", "minus-roa", "the embedded certificate's signature has one bit changed near the start"),
        new Case("roa-certificate-signature-last-part-flipped", "roa", "ee-sig-flip-last", "minus-roa", "the embedded certificate's signature has one bit changed near the end"),
        new Case("roa-certificate-signature-ecdsa-part-removed", "roa", "ee-sig-drop-ecdsa", "minus-roa", "the embedded certificate's combined signature cut down to its ML-DSA part"),
        new Case("roa-certificate-signature-parameters-null", "roa", "ee-sigalg-params-null", "minus-roa", "the embedded certificate's signature algorithm has NULL parameters"),
        new Case("roa-certificate-signature-mislabelled", "roa", "ee-sigalg-other-suite", "minus-roa", "the embedded certificate carries a correct signature whose label names the other new suite"),
        new Case("roa-certificate-inner-algorithm-differs", "roa", "ee-sigalg-inner-rsa", "minus-roa", "the embedded certificate names RSA inside and the real algorithm outside"),
        new Case("roa-certificate-key-parameters-null", "roa", "ee-spki-params-null", "minus-roa", "the embedded certificate's public key identifier has NULL parameters"),
        new Case("roa-certificate-key-truncated", "roa", "ee-spki-truncated", "minus-roa", "the embedded certificate's public key is one byte short"),
        new Case("roa-certificate-key-id-wrong", "roa", "ee-ski-wrong", "minus-roa", "the embedded certificate's key identifier is not the hash of its key"),
        new Case("roa-certificate-rsa-under-new-suite", "roa", "ee-rsa", "minus-roa", "a ROA signed with a one-time RSA key under an authority of another suite (the draft leaves this open; this checker's default refuses it)"),
        new Case("roa-certificate-revoked", "roa", "ee-revoked", "minus-roa", "the ROA's certificate is on the revocation list"),
        new Case("roa-certificate-expired", "roa", "ee-expired", "minus-roa", "the ROA's certificate expired an hour ago"),
        new Case("roa-prefix-not-held", "roa", "roa-prefix-outside", "minus-roa", "the ROA approves a prefix its certificate does not hold"),
        // --- the authority's own certificate
        new Case("authority-signature-first-part-flipped", "cacert", "sig-flip-first", "none", "the authority's certificate has one bit changed near the start of its signature"),
        new Case("authority-signature-last-part-flipped", "cacert", "sig-flip-last", "none", "the authority's certificate has one bit changed near the end of its signature"),
        new Case("authority-signature-ecdsa-part-removed", "cacert", "sig-drop-ecdsa", "none", "the authority's certificate has a combined signature cut down to its ML-DSA part"),
        new Case("authority-signature-parameters-null", "cacert", "sigalg-params-null", "none", "the authority's certificate has NULL parameters on its signature algorithm"),
        new Case("authority-signature-mislabelled", "cacert", "sigalg-other-suite", "none", "the authority's certificate carries a correct signature whose label names the other new suite"),
        new Case("authority-key-parameters-null", "cacert", "spki-params-null", "none", "the authority's public key identifier has NULL parameters"),
        new Case("authority-resources-exceed-parent", "subcert", "resources-exceed", "minus-sub", "the lower authority claims addresses its parent does not hold"),
        new Case("authority-expired", "cacert", "expired", "none", "the authority's certificate expired yesterday"),
        new Case("authority-revoked", "cacert", "revoked", "none", "the authority's certificate is on its parent's revocation list"),
        // --- the manifest and CRL
        new Case("manifest-signature-flipped", "mft", "cms-sig-flip-last", "none", "the manifest's signature has one bit changed"),
        new Case("manifest-hash-wrong", "mft", "hash-mismatch", "none", "the manifest lists a wrong hash for one ROA (RFC 9286: nothing at this publication point may be used)"),
        new Case("manifest-file-missing", "mft", "file-missing", "none", "the manifest lists a file that is not there"),
        new Case("manifest-stale", "mft", "stale", "none", "the manifest's next-update time has passed"),
        new Case("crl-signature-flipped", "crl", "sig-flip-last", "none", "the revocation list's signature has one bit changed"),
        new Case("crl-stale", "crl", "stale", "none", "the revocation list's next-update time has passed")
    );

    static void main(Main.Args a) throws Exception {
        Path out = Path.of(a.need("out"));
        Suite ta = Suite.byLabel(a.get("ta-suite", a.get("suite", "composite-mldsa65-p256")));
        Suite child = Suite.byLabel(a.get("suite", "composite-mldsa65-p256"));
        String only = a.get("case", "all");
        List<Object> index = new ArrayList<>();
        for (Case c : CASES) {
            if (!only.equals("all") && !only.equals(c.name)) continue;
            boolean composite = child == Suite.COMPOSITE_MLDSA65_P256;
            // Faults that only exist for a combined signature are skipped for other suites.
            if (!composite && (c.fault.contains("drop-ecdsa") || c.fault.contains("swap-parts") || c.fault.contains("high-s"))) continue;
            if (child != Suite.RSA && c.fault.equals("cms-digest-sha512")) continue;
            if (child == Suite.RSA && ((c.fault.contains("digest") && !c.fault.equals("cms-digest-sha512")) || c.fault.contains("other-suite") || c.fault.equals("ee-rsa") || c.fault.contains("params-null") || c.fault.contains("inner-rsa"))) continue;
            Forge.Plan plan = Forge.tiny(ta, child);
            if (a.has("at")) plan.now = java.time.Instant.parse(a.need("at"));
            Forge.Node t = plan.tas.get(0), m = t.children.get(0);
            Path dir = out.resolve(c.name);
            Forge f = new Forge(plan, dir);
            String uri = switch (c.target) {
                case "roa" -> m.dir() + "r1.roa";
                case "mft" -> m.dir() + m.id + ".mft";
                case "crl" -> m.dir() + m.id + ".crl";
                case "cacert" -> t.dir() + m.id + ".cer";
                case "subcert" -> m.dir() + m.children.get(0).id + ".cer";
                default -> null;
            };
            if (uri != null) {
                Map<String, Object> flags = new LinkedHashMap<>();
                flags.put(c.fault, true);
                if (c.expect.equals("minus-roa")) flags.put("expect-rejected", true);
                f.faults.put(uri, flags);
            }
            if (c.expect.equals("none")) Forge.kill(m);
            if (c.expect.equals("minus-sub")) Forge.kill(m.children.get(0));
            f.run(2);
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("name", c.name); meta.put("fault", c.why); meta.put("damaged_object", uri == null ? "" : uri);
            meta.put("expect", c.expect); meta.put("expected_vrps", f.stats.vrps.size());
            meta.put("ta_suite", ta.label); meta.put("suite", child.label); meta.put("check_at", plan.now.toString());
            Files.writeString(dir.resolve("case.json"), Json.write(meta));
            index.add(meta);
        }
        Files.writeString(out.resolve("cases.json"), Json.write(index));
        System.out.println(index.size() + " cases written to " + out);
    }
}
