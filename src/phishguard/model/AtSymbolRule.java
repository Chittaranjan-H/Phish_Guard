package phishguard.model;

/**
 * Rule 3: Flags URLs containing '@' which can obscure the actual destination host.
 */
public class AtSymbolRule extends DetectionRule {

    public AtSymbolRule() {
        super("AtSymbolRule", 20, "Contains '@', which can hide the real destination.");
    }

    @Override
    public boolean check(String url) {
        return url != null && url.contains("@");
    }
}
