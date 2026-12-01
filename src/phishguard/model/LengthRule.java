package phishguard.model;

/**
 * Rule 1: Flags unusually long URLs that exceed 75 characters.
 */
public class LengthRule extends DetectionRule {

    private static final int MAX_NORMAL_LENGTH = 75;

    public LengthRule() {
        super("LengthRule", 10, "URL is unusually long.");
    }

    @Override
    public boolean check(String url) {
        return url != null && url.length() > MAX_NORMAL_LENGTH;
    }
}
