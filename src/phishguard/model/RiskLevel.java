package phishguard.model;

/**
 * Represents the risk classification derived from a numeric phishing score.
 */
public enum RiskLevel {
    LOW("Low"),
    MEDIUM("Medium"),
    HIGH("High");

    private final String displayName;

    RiskLevel(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    /**
     * Maps a 0-100 risk score to Low (0-24), Medium (25-49), or High (50-100).
     *
     * @param score calculated risk score
     * @return corresponding RiskLevel
     */
    public static RiskLevel fromScore(int score) {
        if (score >= 50) {
            return HIGH;
        }
        if (score >= 25) {
            return MEDIUM;
        }
        return LOW;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
