package com.devansh.dpi.rule;

import com.devansh.dpi.inspection.InspectionResult;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

public class SuspiciousDomainRule implements Rule {

    private final Set<String> suspiciousDomains;

    public SuspiciousDomainRule(
            Set<String> suspiciousDomains) {

        this.suspiciousDomains = new HashSet<>();

        for (String domain : suspiciousDomains) {
            this.suspiciousDomains.add(normalize(domain));
        }
    }

    @Override
    public SecurityAlert evaluate(
            InspectionResult result) {

        String domain = extractDomain(result);

        if (domain == null) {
            return null;
        }

        if (isSuspicious(normalize(domain))) {

            return new SecurityAlert(
                    "Suspicious Domain Rule",
                    "Suspicious domain detected: " +
                            domain,
                    "HIGH"
            );
        }

        return null;
    }

    /*
     * Matches the domain itself or any parent domain, so a listed
     * "malware-site.com" also covers "update.malware-site.com".
     */
    private boolean isSuspicious(String domain) {

        String candidate = domain;

        while (!candidate.isEmpty()) {

            if (suspiciousDomains.contains(candidate)) {
                return true;
            }

            int dot = candidate.indexOf('.');

            if (dot < 0) {
                return false;
            }

            candidate = candidate.substring(dot + 1);
        }

        return false;
    }

    /*
     * Lower-cases and drops a trailing dot or an HTTP Host port.
     */
    private static String normalize(String domain) {

        String value = domain.trim().toLowerCase(Locale.ROOT);

        int colon = value.indexOf(':');

        if (colon >= 0) {
            value = value.substring(0, colon);
        }

        if (value.endsWith(".")) {
            value = value.substring(0, value.length() - 1);
        }

        return value;
    }

    private String extractDomain(
            InspectionResult result) {

        /*
         * First try HTTP Host
         */
        if (result.hasHttp() &&
                result.getHttpInfo().getHost() != null) {

            return result.getHttpInfo()
                    .getHost();
        }

        /*
         * Then try TLS SNI
         */
        if (result.hasTls() &&
                result.getTlsInfo().hasServerName()) {

            return result.getTlsInfo()
                    .getServerName();
        }

        /*
         * Then try the DNS question name
         */
        if (result.hasDns() &&
                result.getDnsInfo().getQueryName() != null) {

            return result.getDnsInfo()
                    .getQueryName();
        }

        return null;
    }
}