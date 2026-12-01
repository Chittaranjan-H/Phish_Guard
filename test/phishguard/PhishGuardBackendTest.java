package phishguard;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import phishguard.model.RiskLevel;
import phishguard.model.ScanResult;
import phishguard.service.HistoryManager;
import phishguard.service.InvalidUrlException;
import phishguard.service.UrlAnalyzer;

/**
 * Verifies all detection rules, URL validation, bulk scanning, and CSV export.
 */
public class PhishGuardBackendTest {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        UrlAnalyzer analyzer = new UrlAnalyzer();

        // Required 7 test cases from specification
        assertScore(analyzer, "Test 1: Clean HTTPS URL", "https://www.google.com", 0, RiskLevel.LOW);
        assertScore(analyzer, "Test 2: HTTP without HTTPS", "http://www.google.com", 10, RiskLevel.LOW);
        assertScore(analyzer, "Test 3: IPv4 + HTTP + 2 keywords", "http://192.168.1.1/login/verify", 50, RiskLevel.HIGH);
        assertScore(analyzer, "Test 4: @ symbol + HTTP", "http://google.com@evil.com", 30, RiskLevel.MEDIUM);
        assertScore(analyzer, "Test 5: Lookalike + HTTP + keywords", "http://paypa1-secure-login.com/verify", 50, RiskLevel.HIGH);

        StringBuilder longUrl = new StringBuilder("https://example.com/");
        for (int i = 0; i < 80; i++) {
            longUrl.append('a');
        }
        assertScore(analyzer, "Test 6: Long URL (>75 chars)", longUrl.toString(), 10, RiskLevel.LOW);
        assertScore(analyzer, "Test 7: Subdomains + HTTP + keywords", "http://a.b.c.d.example.com/update/account", 40, RiskLevel.MEDIUM);

        // Max mutually compatible rules: Length(10)+At(20)+Subdomain(15)+Https(10)+Lookalike(25)+Words(15) = 95
        assertScore(
                analyzer,
                "High multi-rule score (95)",
                "http://user@a.b.c.d.paypa1.com/login/verify/update/secure/account/123456789012345",
                95,
                RiskLevel.HIGH
        );

        // Validation failure cases
        assertInvalid(analyzer, "Empty string", "");
        assertInvalid(analyzer, "Whitespace only", "   ");
        assertInvalid(analyzer, "URL with internal spaces", "https://www.goo gle.com");
        assertInvalid(analyzer, "Missing scheme", "www.google.com");
        assertInvalid(analyzer, "Unsupported scheme", "ftp://example.com/file");
        assertInvalid(analyzer, "Invalid IPv4 octet", "http://999.168.1.1/login");
        assertInvalid(analyzer, "Invalid IPv4 leading zero", "http://192.168.01.1/login");
        assertInvalid(analyzer, "Invalid hostname without TLD", "http://invalidhost/path");
        assertInvalid(analyzer, "Malformed URL", "http://");

        // Bulk scan & HistoryManager verification
        HistoryManager historyManager = new HistoryManager();
        File tempTxt = Files.createTempFile("phishguard-urls-", ".txt").toFile();
        File tempCsv = Files.createTempFile("phishguard-export-", ".csv").toFile();
        tempTxt.deleteOnExit();
        tempCsv.deleteOnExit();

        List<String> fileLines = Arrays.asList(
                "https://www.google.com",
                "",
                "not a valid url",
                "http://192.168.1.1/login/verify",
                "http://google.com@evil.com?q=test,1"
        );
        Files.write(tempTxt.toPath(), fileLines, StandardCharsets.UTF_8);

        List<String> loadedUrls = historyManager.readUrlsFromFile(tempTxt);
        assertTrue("Loaded 4 non-empty lines", loadedUrls.size() == 4);

        List<ScanResult> bulkResults = analyzer.analyze(loadedUrls);
        assertTrue("Bulk analyzed 3 valid URLs", bulkResults.size() == 3);
        assertTrue("Bulk ranked highest risk first (50)", bulkResults.get(0).getRiskScore() == 50);
        assertTrue("Bulk ranked second risk (30)", bulkResults.get(1).getRiskScore() == 30);
        assertTrue("Bulk ranked lowest risk last (0)", bulkResults.get(2).getRiskScore() == 0);

        historyManager.addResults(bulkResults);
        Map<RiskLevel, Long> counts = historyManager.getRiskLevelCounts();
        assertTrue("Count HIGH == 1", counts.getOrDefault(RiskLevel.HIGH, 0L) == 1L);
        assertTrue("Count MEDIUM == 1", counts.getOrDefault(RiskLevel.MEDIUM, 0L) == 1L);
        assertTrue("Count LOW == 1", counts.getOrDefault(RiskLevel.LOW, 0L) == 1L);

        historyManager.exportToCsv(tempCsv);
        List<String> csvLines = Files.readAllLines(tempCsv.toPath(), StandardCharsets.UTF_8);
        assertTrue("CSV has header + 3 rows", csvLines.size() == 4);
        assertTrue("CSV header matches", "url,score,verdict,time,reasons".equals(csvLines.get(0)));
        assertTrue("CSV quotes URLs containing commas", csvLines.get(2).contains("\"http://google.com@evil.com?q=test,1\""));

        historyManager.clearHistory();
        assertTrue("History cleared", historyManager.isEmpty());

        System.out.println("====================================");
        System.out.println("Passed: " + passed + ", Failed: " + failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    private static void assertScore(
            UrlAnalyzer analyzer,
            String name,
            String url,
            int expectedScore,
            RiskLevel expectedLevel) {
        try {
            ScanResult result = analyzer.analyze(url);
            if (result.getRiskScore() == expectedScore && result.getRiskLevel() == expectedLevel) {
                passed++;
                System.out.println("[PASS] " + name + " -> score=" + result.getRiskScore()
                        + ", level=" + result.getRiskLevel());
            } else {
                failed++;
                System.out.println("[FAIL] " + name + " -> expected score=" + expectedScore
                        + " (" + expectedLevel + "), got score=" + result.getRiskScore()
                        + " (" + result.getRiskLevel() + ")");
            }
        } catch (InvalidUrlException ex) {
            failed++;
            System.out.println("[FAIL] " + name + " -> unexpected exception: " + ex.getMessage());
        }
    }

    private static void assertInvalid(UrlAnalyzer analyzer, String name, String url) {
        try {
            ScanResult result = analyzer.analyze(url);
            failed++;
            System.out.println("[FAIL] " + name + " -> expected InvalidUrlException, got score=" + result.getRiskScore());
        } catch (InvalidUrlException ex) {
            passed++;
            System.out.println("[PASS] " + name + " -> rejected (" + ex.getMessage() + ")");
        }
    }

    private static void assertTrue(String name, boolean condition) {
        if (condition) {
            passed++;
            System.out.println("[PASS] " + name);
        } else {
            failed++;
            System.out.println("[FAIL] " + name);
        }
    }
}
