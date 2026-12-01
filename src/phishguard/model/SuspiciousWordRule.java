package phishguard.model;

import java.util.Arrays;
import java.util.List;

/**
 * Rule 7: Flags URLs containing at least two suspicious phishing keywords.
 */
public class SuspiciousWordRule extends DetectionRule {

    private static final List<String> SUSPICIOUS_WORDS = Arrays.asList(
            "login",
            "verify",
            "update",
            "secure",
            "account",
            "bank",
            "free",
            "bonus",
            "password",
            "confirm"
    );

    public SuspiciousWordRule() {
        super("SuspiciousWordRule", 15, "Contains several sensitive words.");
    }

    @Override
    public boolean check(String url) {
        if (url == null || url.isEmpty()) {
            return false;
        }
        String lowerUrl = url.toLowerCase();
        // Count how many predefined suspicious words appear in the URL
        long matchCount = SUSPICIOUS_WORDS.stream()
                .filter(lowerUrl::contains)
                .count();
        return matchCount >= 2;
    }
}
