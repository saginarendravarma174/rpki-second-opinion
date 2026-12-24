package secondopinion;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** The generator's answer sheet and the checker's answer must be the same set of routes. */
class RoundTripTest {

    static Validator.Result check(Path tree, Validator.Options o) throws Exception {
        List<Tal> tals = new ArrayList<>();
        try (var s = Files.list(tree.resolve("tals"))) { for (Path p : (Iterable<Path>) s::iterator) tals.add(Tal.read(p)); }
        return new Validator(new Store().cache(tree.resolve("cache")), o).run(tals);
    }

    static Set<String> csv(Validator.Result r) {
        Set<String> s = new TreeSet<>();
        for (Payloads.Vrp v : r.vrps) s.add(v.csv());
        return s;
    }

    static Set<String> expected(Forge f) {
        Set<String> s = new TreeSet<>();
        for (Payloads.Vrp v : f.stats.vrps) s.add(v.csv());
        return s;
    }

    @ParameterizedTest
    @EnumSource(Suite.class)
    void everySuiteRoundTrips(Suite suite, @TempDir Path dir) throws Exception {
        Forge f = new Forge(Forge.tiny(suite, suite), dir);
        f.run(2);
        Validator.Result r = check(dir, new Validator.Options());
        assertTrue(r.findings.isEmpty(), () -> r.sortedFindings().toString());
        assertEquals(expected(f), csv(r));
        assertEquals(8, r.vrps.size());
        assertEquals(1, r.aspas.size());
        assertEquals(3, r.pointsOk.sum());
    }

    @Test
    void mixedTreeDependsOnPolicy(@TempDir Path dir) throws Exception {
        Forge f = new Forge(Forge.tiny(Suite.RSA, Suite.COMPOSITE_MLDSA65_P256), dir);
        f.run(2);

        Validator.Result open = check(dir, new Validator.Options());
        assertEquals(expected(f), csv(open));
        assertEquals(1, open.mixedLinks.sum());

        Validator.Options rsaOnly = new Validator.Options();
        rsaOnly.allowed = EnumSet.of(Suite.RSA);
        assertEquals(0, check(dir, rsaOnly).vrps.size(), "a checker without the new suite sees nothing under the switch");

        Validator.Options noMix = new Validator.Options();
        noMix.mixing = Validator.Mixing.NONE;
        assertEquals(0, check(dir, noMix).vrps.size());

        Validator.Options pqOnly = new Validator.Options();
        pqOnly.allowed = EnumSet.of(Suite.COMPOSITE_MLDSA65_P256);
        Validator.Result afterQDay = check(dir, pqOnly);
        assertFalse(afterQDay.trustAnchorOk, "once RSA is distrusted, a tree rooted in RSA has no valid path");
        assertEquals(0, afterQDay.vrps.size());
    }

    @Test
    void publicShapeIsTheSameUnderEverySuite(@TempDir Path dir) throws Exception {
        Forge a = new Forge(Forge.publicShape(0.002, 5, Suite.MLDSA44), dir.resolve("a"));
        a.run(4);
        Forge.Plan p = Forge.publicShape(0.002, 5, Suite.RSA);
        p.rsaEePool = 4;
        Forge b = new Forge(p, dir.resolve("b"));
        b.run(4);
        assertEquals(expected(a), expected(b));
        assertEquals(expected(a), csv(check(dir.resolve("a"), new Validator.Options())));
        assertEquals(expected(b), csv(check(dir.resolve("b"), new Validator.Options())));
    }

    @Test
    void addressesPrintTheUsualWay() {
        assertEquals("2001:db8::/32", Resources.parsePrefix("2001:db8:0:0:0:0:0:0/32").toString());
        assertEquals("::/0", Resources.parsePrefix("::/0").toString());
        assertEquals("2001:db8:0:1::/64", Resources.parsePrefix("2001:db8:0:1:0:0:0:0/64").toString());
        assertEquals("192.0.2.0/24", Resources.parsePrefix("192.0.2.0/24").toString());
    }
}
