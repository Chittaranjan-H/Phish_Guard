package phishguard.service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import phishguard.model.AtSymbolRule;
import phishguard.model.DetectionRule;
import phishguard.model.HttpsRule;
import phishguard.model.IpAddressRule;
import phishguard.model.LengthRule;
import phishguard.model.LookalikeRule;
import phishguard.model.RiskLevel;
import phishguard.model.ScanResult;
import phishguard.model.SubdomainRule;
import phishguard.model.SuspiciousWordRule;
import phishguard.util.UrlUtils;

/**
 * Executes all phishing detection rules against URLs and computes risk scores.
 */
public class UrlAnalyzer {

    private static final int MAX_RISK_SCORE = 100;

    private final List<DetectionRule> rules;

    /**
     * Initializes the analyzer with all seven independent detection rules.
     */
    public UrlAnalyzer() {
        this.rules = Collections.unmodifiableList(Arrays.asList(
                new LengthRule(),
                new IpAddressRule(),
                new AtSymbolRule(),
                new SubdomainRule(),
                new HttpsRule(),
                new LookalikeRule(),
                new SuspiciousWordRule()
        ));
    }

    /**
     * Validates and analyzes a single URL against every detection rule.
     *
     * @param rawUrl the URL text to inspect
     * @return a ScanResult containing score, verdict, triggered reasons, and timestamp
     * @throws InvalidUrlException if the URL fails validation
     */
    public ScanResult analyze(String rawUrl) throws InvalidUrlException {
        String validUrl = UrlUtils.validateUrl(rawUrl);

        // Filter to only the rules whose pattern is triggered by this URL
        List<DetectionRule> triggeredRules = rules.stream()
                .filter(rule -> rule.check(validUrl))
                .collect(Collectors.toList());

        // Sum triggered rule weights and cap the total risk score at 100
        int totalScore = triggeredRules.stream()
                .mapToInt(rule -> rule.score(validUrl))
                .sum();
        int cappedScore = Math.min(totalScore, MAX_RISK_SCORE);

        // Map each triggered rule to its user-facing explanation
        List<String> reasons = triggeredRules.stream()
                .map(DetectionRule::getReason)
                .collect(Collectors.toList());

        RiskLevel riskLevel = RiskLevel.fromScore(cappedScore);
        return new ScanResult(validUrl, cappedScore, riskLevel, reasons);
    }

    /**
     * Overloaded method that analyzes a list of URLs, skips invalid entries,
     * and ranks valid results from highest to lowest risk score.
     *
     * @param rawUrls list of candidate URL strings
     * @return valid ScanResult objects sorted descending by risk score
     */
    public List<ScanResult> analyze(List<String> rawUrls) {
        if (rawUrls == null || rawUrls.isEmpty()) {
            return new ArrayList<>();
        }

        return rawUrls.stream()
                .map(this::tryAnalyze)
                .filter(Optional::isPresent)
                .map(Optional::get)
                .sorted(Comparator.comparingInt(ScanResult::getRiskScore).reversed())
                .collect(Collectors.toList());
    }

    private Optional<ScanResult> tryAnalyze(String rawUrl) {
        try {
            return Optional.of(analyze(rawUrl));
        } catch (InvalidUrlException ex) {
            // Invalid lines are skipped in bulk mode while keeping the exception meaningful
            return Optional.empty();
        }
    }
}
