package phishguard.model;

import phishguard.util.UrlUtils;

/**
 * Rule 5: Flags URLs that do not use the HTTPS scheme.
 */
public class HttpsRule extends DetectionRule {

    public HttpsRule() {
        super("HttpsRule", 10, "Does not use HTTPS.");
    }

    @Override
    public boolean check(String url) {
        String scheme = UrlUtils.extractScheme(url);
        return !"https".equalsIgnoreCase(scheme);
    }
}
