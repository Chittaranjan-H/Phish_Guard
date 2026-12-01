package phishguard.model;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Immutable data model representing the outcome of analyzing a single URL.
 */
public class ScanResult {

    private static final DateTimeFormatter TIME_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final String url;
    private final int riskScore;
    private final RiskLevel riskLevel;
    private final List<String> reasons;
    private final LocalDateTime scanTime;

    /**
     * Creates a ScanResult stamped with the current local time.
     */
    public ScanResult(String url, int riskScore, RiskLevel riskLevel, List<String> reasons) {
        this(url, riskScore, riskLevel, reasons, LocalDateTime.now());
    }

    /**
     * Creates a ScanResult with an explicit scan timestamp.
     */
    public ScanResult(
            String url,
            int riskScore,
            RiskLevel riskLevel,
            List<String> reasons,
            LocalDateTime scanTime) {
        this.url = url;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;
        this.reasons = Collections.unmodifiableList(new ArrayList<>(reasons));
        this.scanTime = scanTime;
    }

    public String getUrl() {
        return url;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public List<String> getReasons() {
        return reasons;
    }

    public LocalDateTime getScanTime() {
        return scanTime;
    }

    public String getFormattedScanTime() {
        return scanTime.format(TIME_FORMATTER);
    }
}
