package phishguard.model;

/**
 * Abstract base class for all phishing URL detection rules.
 * Demonstrates abstraction, inheritance, and common scoring behavior.
 */
public abstract class DetectionRule implements Scorable {

    private final String ruleName;
    private final int weight;
    private final String reason;

    /**
     * Constructs a detection rule with its identifying metadata.
     *
     * @param ruleName name of the rule
     * @param weight   risk score weight added when triggered
     * @param reason   explanation displayed when triggered
     */
    protected DetectionRule(String ruleName, int weight, String reason) {
        this.ruleName = ruleName;
        this.weight = weight;
        this.reason = reason;
    }

    /**
     * Checks whether the given URL triggers this detection rule.
     *
     * @param url validated URL string
     * @return true if the suspicious pattern is detected
     */
    public abstract boolean check(String url);

    /**
     * Common scoring implementation shared by all subclasses via polymorphism.
     */
    @Override
    public int score(String url) {
        return check(url) ? weight : 0;
    }

    public String getRuleName() {
        return ruleName;
    }

    @Override
    public int getWeight() {
        return weight;
    }

    @Override
    public String getReason() {
        return reason;
    }
}
