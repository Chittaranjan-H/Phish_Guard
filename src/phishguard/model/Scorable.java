package phishguard.model;

/**
 * Defines scoring behavior for phishing detection rules.
 */
public interface Scorable {

    /**
     * Evaluates the given URL and returns the score contributed by this rule.
     *
     * @param url validated URL to evaluate
     * @return rule weight if triggered, otherwise 0
     */
    int score(String url);

    /**
     * Returns the fixed point weight assigned to this rule.
     *
     * @return point weight
     */
    int getWeight();

    /**
     * Returns the human-readable reason shown when this rule triggers.
     *
     * @return reason text
     */
    String getReason();
}
