package phishguard.model;

import java.util.Arrays;
import java.util.List;
import phishguard.util.UrlUtils;

/**
 * Rule 6: Flags hostnames containing lookalike spellings of well-known brands.
 */
public class LookalikeRule extends DetectionRule {

    private static final List<String> LOOKALIKE_BRANDS = Arrays.asList(
            "paypa1",
            "paypai",
            "g00gle",
            "gooogle",
            "faceb00k",
            "amaz0n",
            "arnazon",
            "micros0ft",
            "netfliix",
            "app1e"
    );

    public LookalikeRule() {
        super("LookalikeRule", 25, "Imitates a well-known brand name.");
    }

    @Override
    public boolean check(String url) {
        String host = UrlUtils.extractHostname(url);
        // Check with Stream anyMatch and method reference for readability
        return LOOKALIKE_BRANDS.stream().anyMatch(host::contains);
    }
}
