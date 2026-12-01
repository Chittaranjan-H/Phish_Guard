package phishguard.util;

import java.net.URI;
import java.net.URISyntaxException;
import phishguard.service.InvalidUrlException;

/**
 * Utility methods for validating and parsing URLs without making network connections.
 */
public final class UrlUtils {

    private static final int MAX_PORT = 65535;

    private UrlUtils() {
        // Prevent instantiation of utility class.
    }

    /**
     * Validates raw user input as an HTTP or HTTPS URL and returns the trimmed URL.
     *
     * @param rawUrl the URL string entered by the user
     * @return trimmed valid URL string
     * @throws InvalidUrlException if the URL is empty, contains whitespace, or has an invalid scheme or host
     */
    public static String validateUrl(String rawUrl) throws InvalidUrlException {
        if (rawUrl == null || rawUrl.trim().isEmpty()) {
            throw new InvalidUrlException("Please enter a URL to analyze.");
        }

        String trimmedUrl = rawUrl.trim();
        if (containsWhitespace(trimmedUrl)) {
            throw new InvalidUrlException("URL must not contain spaces.");
        }

        URI uri = parseUri(trimmedUrl);
        String scheme = uri.getScheme();
        if (scheme == null || scheme.isEmpty()) {
            throw new InvalidUrlException("URL must start with http:// or https://.");
        }

        if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
            throw new InvalidUrlException("Unsupported scheme '" + scheme + "'. Only http and https are allowed.");
        }

        int port = uri.getPort();
        if (port > MAX_PORT) {
            throw new InvalidUrlException("URL port number is out of valid range.");
        }

        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            throw new InvalidUrlException("URL is missing a valid hostname.");
        }

        if (!isValidHostname(host)) {
            throw new InvalidUrlException("Invalid hostname: " + host);
        }

        return trimmedUrl;
    }

    /**
     * Extracts the lowercase hostname from a URL string using java.net.URI.
     *
     * @param url the URL string
     * @return lowercase hostname, or an empty string if it cannot be extracted
     */
    public static String extractHostname(String url) {
        if (url == null || url.trim().isEmpty()) {
            return "";
        }
        try {
            URI uri = new URI(url.trim());
            String host = uri.getHost();
            return host == null ? "" : host.toLowerCase();
        } catch (URISyntaxException ex) {
            return "";
        }
    }

    /**
     * Extracts the lowercase scheme (e.g., http or https) from a URL string.
     *
     * @param url the URL string
     * @return lowercase scheme, or an empty string if unavailable
     */
    public static String extractScheme(String url) {
        if (url == null || url.trim().isEmpty()) {
            return "";
        }
        try {
            URI uri = new URI(url.trim());
            String scheme = uri.getScheme();
            return scheme == null ? "" : scheme.toLowerCase();
        } catch (URISyntaxException ex) {
            return "";
        }
    }

    /**
     * Checks whether the given host string is a valid IPv4 address (four octets from 0 to 255).
     *
     * @param host the hostname to inspect
     * @return true if host is a valid IPv4 address
     */
    public static boolean isValidIpv4(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }

        String[] octets = host.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }

        for (String octet : octets) {
            if (!isValidIpv4Octet(octet)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Counts the number of dot characters in the provided text.
     *
     * @param text input text such as a hostname
     * @return number of '.' characters
     */
    public static int countDots(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '.') {
                count++;
            }
        }
        return count;
    }

    private static URI parseUri(String url) throws InvalidUrlException {
        try {
            return new URI(url);
        } catch (URISyntaxException ex) {
            throw new InvalidUrlException("Malformed URL: " + ex.getReason(), ex);
        }
    }

    private static boolean containsWhitespace(String text) {
        return text.chars().anyMatch(Character::isWhitespace);
    }

    private static boolean isValidIpv4Octet(String octet) {
        if (octet.isEmpty() || octet.length() > 3) {
            return false;
        }
        for (int i = 0; i < octet.length(); i++) {
            if (!Character.isDigit(octet.charAt(i))) {
                return false;
            }
        }
        // Reject leading zeros such as "01" while allowing "0"
        if (octet.length() > 1 && octet.charAt(0) == '0') {
            return false;
        }
        int value = Integer.parseInt(octet);
        return value >= 0 && value <= 255;
    }

    private static boolean isValidHostname(String host) {
        if (isValidIpv4(host)) {
            return true;
        }

        // Reject malformed numeric hosts like 999.999.999.999
        if (isAllDigitsAndDots(host)) {
            return false;
        }

        if (host.startsWith(".") || host.endsWith(".") || !host.contains(".")) {
            return false;
        }

        String[] labels = host.split("\\.", -1);
        for (String label : labels) {
            if (!isValidDomainLabel(label)) {
                return false;
            }
        }

        String topLevelDomain = labels[labels.length - 1];
        return !isAllDigits(topLevelDomain);
    }

    private static boolean isValidDomainLabel(String label) {
        if (label.isEmpty() || label.length() > 63) {
            return false;
        }
        if (label.startsWith("-") || label.endsWith("-")) {
            return false;
        }
        for (int i = 0; i < label.length(); i++) {
            char ch = label.charAt(i);
            boolean validChar = Character.isLetterOrDigit(ch) || ch == '-';
            if (!validChar) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAllDigitsAndDots(String text) {
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (!Character.isDigit(ch) && ch != '.') {
                return false;
            }
        }
        return true;
    }

    private static boolean isAllDigits(String text) {
        for (int i = 0; i < text.length(); i++) {
            if (!Character.isDigit(text.charAt(i))) {
                return false;
            }
        }
        return !text.isEmpty();
    }
}
