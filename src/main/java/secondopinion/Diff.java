package secondopinion;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Compares lists of approved routes from different checkers. Input files are
 * CSV with "ASN,IP Prefix,Max Length" first on each line (more columns are
 * ignored), which is what this checker, rpki-client and Routinator all write.
 */
final class Diff {

    static Set<String> load(Path p) throws Exception {
        Set<String> s = new TreeSet<>();
        for (String line : Files.readAllLines(p)) {
            String[] c = line.strip().split(",");
            if (c.length < 3 || !c[0].toUpperCase().startsWith("AS") || c[0].equalsIgnoreCase("ASN")) continue;
            Resources.Prefix pre = Resources.parsePrefix(c[1].strip());
            s.add(c[0].strip().toUpperCase() + "," + pre + "," + Integer.parseInt(c[2].strip()));
        }
        return s;
    }

    /** ASPA lists: one "customer,providers" line each, header skipped, compared as text. */
    static Set<String> loadAspas(Path p) throws Exception {
        Set<String> s = new TreeSet<>();
        for (String line : Files.readAllLines(p)) {
            line = line.strip();
            if (line.isEmpty() || !line.toUpperCase().startsWith("AS") || !Character.isDigit(line.charAt(2))) continue;
            s.add(line.toUpperCase());
        }
        return s;
    }

    /** Arguments are name=file pairs; the first is the reference. Exit status 0 when all agree. */
    static int main(Main.Args a) throws Exception {
        List<String> names = new ArrayList<>();
        List<Set<String>> sets = new ArrayList<>();
        for (String r : a.rest) {
            int eq = r.indexOf('=');
            names.add(eq < 0 ? r : r.substring(0, eq));
            Path file = Path.of(eq < 0 ? r : r.substring(eq + 1));
            sets.add(a.has("aspas") ? loadAspas(file) : load(file));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        boolean same = true;
        Map<String, Object> counts = new LinkedHashMap<>();
        for (int i = 0; i < sets.size(); i++) counts.put(names.get(i), sets.get(i).size());
        out.put(a.has("aspas") ? "aspas" : "vrps", counts);
        List<Object> diffs = new ArrayList<>();
        for (int i = 1; i < sets.size(); i++) {
            Set<String> missing = new TreeSet<>(sets.get(0)); missing.removeAll(sets.get(i));
            Set<String> extra = new TreeSet<>(sets.get(i)); extra.removeAll(sets.get(0));
            if (missing.isEmpty() && extra.isEmpty()) continue;
            same = false;
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("checker", names.get(i)); d.put("reference", names.get(0));
            d.put("missing", missing.size()); d.put("extra", extra.size());
            d.put("missing_sample", new ArrayList<>(missing).subList(0, Math.min(5, missing.size())));
            d.put("extra_sample", new ArrayList<>(extra).subList(0, Math.min(5, extra.size())));
            diffs.add(d);
        }
        out.put("agree", same);
        out.put("differences", diffs);
        System.out.print(Json.write(out));
        return same ? 0 : 3;
    }
}
