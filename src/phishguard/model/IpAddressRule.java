package phishguard.model;

import phishguard.util.UrlUtils;

/**
 * Rule 2: Flags URLs that use an IPv4 address instead of a domain name.
 */
public class IpAddressRule extends DetectionRule {

    public IpAddressRule() {
        super("IpAddressRule", 25, "Uses an IP address instead of a domain name.");
    }

    @Override
    public boolean check(String url) {
        String host = UrlUtils.extractHostname(url);
        return UrlUtils.isValidIpv4(host);
    }
}
