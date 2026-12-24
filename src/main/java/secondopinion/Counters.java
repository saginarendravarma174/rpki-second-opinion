package secondopinion;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.LongAdder;

/** Counts signature checks by suite. */
public final class Counters {
    private final Map<Suite, LongAdder> verifies = new EnumMap<>(Suite.class);
    public Counters() { for (Suite s : Suite.values()) verifies.put(s, new LongAdder()); }
    public void verify(Suite s) { verifies.get(s).increment(); }
    public long count(Suite s) { return verifies.get(s).sum(); }
}
