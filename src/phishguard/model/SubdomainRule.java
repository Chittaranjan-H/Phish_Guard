package phishguard.model;

import phishguard.util.UrlUtils;

/**
 * Rule 4: Flags hostnames with more than three dots, indicating excessive subdomains.
 */
public class SubdomainRule extends DetectionRule {

    private static final int MAX_NORMAL_DOTS = 3;

    public SubdomainRule() {
        super("SubdomainRule", 15, "Too many subdomains.");
    }

    @Override
    public boolean check(String url) {
        String host = UrlUtils.extractHostname(url);
        return UrlUtils.countDots(host) > MAX_NORMAL_DOTS;
    }
}
