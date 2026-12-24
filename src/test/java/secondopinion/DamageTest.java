package secondopinion;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

/** Every damage case must come out exactly as its answer sheet says, for each suite it applies to. */
class DamageTest {

    @TestFactory
    Stream<DynamicTest> everyCase(@TempDir Path dir) throws Exception {
        Map<String, Path> trees = new LinkedHashMap<>();
        for (Suite s : new Suite[] {Suite.COMPOSITE_MLDSA65_P256, Suite.MLDSA65, Suite.RSA}) {
            Path out = dir.resolve(s.label);
            Damage.main(new Main.Args(new String[] {"damage", "--out", out.toString(), "--suite", s.label}));
            try (var l = Files.list(out)) {
                for (Path p : (Iterable<Path>) l.sorted()::iterator) if (Files.isDirectory(p)) trees.put(s.label + " / " + p.getFileName(), p);
            }
        }
        assertTrue(trees.size() > 90);
        return trees.entrySet().stream().map(e -> DynamicTest.dynamicTest(e.getKey(), () -> {
            Validator.Result r = RoundTripTest.check(e.getValue(), new Validator.Options());
            String want = Files.readString(e.getValue().resolve("expected-vrps.csv")).strip();
            StringBuilder got = new StringBuilder("ASN,IP Prefix,Max Length");
            for (Payloads.Vrp v : r.sortedVrps()) got.append('\n').append(v.csv());
            assertEquals(want, got.toString(), () -> r.sortedFindings().toString());
            boolean clean = e.getKey().endsWith("clean") || e.getKey().endsWith("second-form");
            assertEquals(clean, r.findings.isEmpty(), "a damaged tree must produce a finding, a clean one none");
        }));
    }
}
