package phishguard.service;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import phishguard.model.RiskLevel;
import phishguard.model.ScanResult;

/**
 * Manages scan history storage, risk sorting, statistics, file loading, and CSV export.
 */
public class HistoryManager {

    private static final String CSV_HEADER = "url,score,verdict,time,reasons";

    private final List<ScanResult> history = new ArrayList<>();

    public void addResult(ScanResult result) {
        if (result != null) {
            history.add(result);
        }
    }

    public void addResults(List<ScanResult> results) {
        if (results != null) {
            history.addAll(results);
        }
    }

    public List<ScanResult> getHistory() {
        return Collections.unmodifiableList(history);
    }

    public void clearHistory() {
        history.clear();
    }

    public boolean isEmpty() {
        return history.isEmpty();
    }

    /**
     * Returns all stored scan results sorted from highest to lowest risk score.
     */
    public List<ScanResult> getSortedByRisk() {
        return history.stream()
                .sorted(Comparator.comparingInt(ScanResult::getRiskScore).reversed())
                .collect(Collectors.toList());
    }

    /**
     * Counts scan results grouped by RiskLevel using Java Streams.
     */
    public Map<RiskLevel, Long> getRiskLevelCounts() {
        return history.stream()
                .collect(Collectors.groupingBy(ScanResult::getRiskLevel, Collectors.counting()));
    }

    /**
     * Reads all non-empty lines from a plain text file for bulk URL scanning.
     *
     * @param file input .txt file
     * @return list of trimmed non-empty lines
     * @throws IOException if the file cannot be read
     */
    public List<String> readUrlsFromFile(File file) throws IOException {
        Predicate<String> nonNull = Objects::nonNull;
        Predicate<String> isEmpty = String::isEmpty;
        // Predicate composition to retain only non-null, non-blank lines
        Predicate<String> validLine = nonNull.and(isEmpty.negate());

        try (Stream<String> lines = Files.lines(file.toPath(), StandardCharsets.UTF_8)) {
            return lines.map(String::trim)
                    .filter(validLine)
                    .collect(Collectors.toList());
        }
    }

    /**
     * Exports the current scan history to a CSV file with proper escaping.
     *
     * @param file destination CSV file
     * @throws IOException if writing fails
     */
    public void exportToCsv(File file) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(file.toPath(), StandardCharsets.UTF_8)) {
            writer.write(CSV_HEADER);
            writer.newLine();

            for (ScanResult result : history) {
                writer.write(formatCsvRow(result));
                writer.newLine();
            }
        }
    }

    private String formatCsvRow(ScanResult result) {
        String reasonsText = result.getReasons().isEmpty()
                ? "No suspicious patterns found."
                : String.join("; ", result.getReasons());

        return escapeCsv(result.getUrl()) + ","
                + result.getRiskScore() + ","
                + escapeCsv(result.getRiskLevel().getDisplayName()) + ","
                + escapeCsv(result.getFormattedScanTime()) + ","
                + escapeCsv(reasonsText);
    }

    private String escapeCsv(String value) {
        if (value == null) {
            return "";
        }
        boolean needsQuotes = value.contains(",")
                || value.contains("\"")
                || value.contains("\n")
                || value.contains("\r");
        if (!needsQuotes) {
            return value;
        }
        String escaped = value.replace("\"", "\"\"");
        return "\"" + escaped + "\"";
    }
}
