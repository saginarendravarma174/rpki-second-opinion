package secondopinion;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.LongAdder;

/** Finds the local copy of an rsync address. Nothing is ever fetched from a network. */
public final class Store {
    private record Mapping(String prefix, Path dir) {}
    private final List<Mapping> mappings = new ArrayList<>();
    private Path cache;
    public final LongAdder bytesRead = new LongAdder(), filesRead = new LongAdder();
    public long maxObjectBytes = 64L << 20;

    /** Files for addresses that start with {@code prefix} are looked up under {@code dir}. */
    public Store map(String prefix, Path dir) { mappings.add(new Mapping(prefix, dir)); return this; }

    /** A cache laid out as host/module/path, the way rsync-based validators store it. */
    public Store cache(Path dir) { cache = dir; return this; }

    public Path locate(String uri) {
        for (Mapping m : mappings) if (uri.startsWith(m.prefix)) return safe(m.dir, uri.substring(m.prefix.length()));
        if (cache != null && uri.startsWith("rsync://")) {
            String rest = uri.substring("rsync://".length());
            Path p = safe(cache, rest);
            if (p != null && Files.exists(p)) return p;
            int slash = rest.indexOf('/');
            int colon = rest.indexOf(':');
            if (colon > 0 && slash > colon) return safe(cache, rest.substring(0, colon) + rest.substring(slash));
            return p;
        }
        return null;
    }

    private static Path safe(Path root, String rel) {
        if (rel.contains("..") || rel.startsWith("/")) return null;
        Path p = root.resolve(rel).normalize();
        return p.startsWith(root.normalize()) ? p : null;
    }

    /** The file's bytes, or null when there is no such file. */
    public byte[] read(String uri) throws Bad {
        Path p = locate(uri);
        if (p == null || !Files.isRegularFile(p)) return null;
        try {
            if (Files.size(p) > maxObjectBytes) throw new Bad("store.too-large", uri);
            byte[] b = Files.readAllBytes(p);
            bytesRead.add(b.length);
            filesRead.increment();
            return b;
        } catch (IOException e) {
            return null;
        }
    }
}
