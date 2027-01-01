# PatchGuard coverage — threats, phishing, government norms

Offline deterministic catalog (100+ rules) in `src/patchguard/catalog.py`,
each finding: severity, confidence, CWE or Indian-law reference, exact
file:line, why it matters, concrete fix. Secrets/PAN/Aadhaar/card values
are redacted in every report format.

## Cyber threats
Secrets & keys, injection (SQL/NoSQL/LDAP/SSTI/XXE/SSRF/path traversal/
zip-slip/argument/prototype pollution/mass assignment), XSS & template
escaping, auth/session/JWT/cookies/CSRF/OTP/rate-limit/captcha, IDOR,
CORS/CSP/HSTS/clickjacking/postMessage, TLS/mixed content, broken crypto,
insecure RNG, file upload, supply chain (curl|sh, unpinned/insecure deps,
privileged containers, 777 perms), debug/stack-trace/directory exposure,
sensitive logging, C buffer-overflow/format-string, ReDoS.

## Phishing & fraud
Punycode, typosquat brands, shorteners, raw-IP login/payment, @ host
confusion, urgency credential copy, OTP/PIN/CVV asks, external/GET/HTTP
password forms, hidden iframes, clipboard payment-swap, executable/APK
downloads, risky TLDs, QR-pay without payee display, weak DMARC, fake
virus/support alerts.

## Government norms — online business (India)
DPDP Act 2023 (consent, pre-ticked/bundled, retention, data sale, tracking,
Aadhaar/PAN), Consumer Protection Act + E-Commerce Rules 2020 (grievance
officer 48h/30d, refunds/returns, total price incl. GST, MRP/discount,
country of origin), CCPA dark-pattern guidelines 2023 (fake scarcity,
confirmshaming, subscription traps), RBI (card storage ban, digital
lending APR/KFS), SEBI (guaranteed returns), TRAI/WhatsApp (DLT, opt-in,
templates), Legal Metrology (MRP/net quantity), RERA, FSSAI, GST,
Drugs & Magic Remedies, ASCI/CCPA endorsements & fake reviews, WCAG/RPwD
accessibility. Absence checks fire when a commerce page adds checkout
without grievance/refund/privacy/terms.

## Government norms — offline business websites
Real address/PIN/phone/opening hours (no placeholders), Shop Act/trade
licence display, GSTIN on site/invoices, FSSAI licence for food, Legal
Metrology pack details, no-bill/cash-discount GST evasion, regulated
services licensing (pharmacy/clinic/salon/gym/coaching), CCTV notice,
accessibility of the site itself.

## Offline core, online updates
Core review: zero network. `--check-updates <https-manifest>` is the only
online path, user-invoked, HTTPS-only, SHA-256-verified, never executes
downloaded content. Use it when online to refresh threat/norm rules.

## Honest limits
Regex/heuristic rules on added lines: fast, predictable, some false
positives (confidence shown), no cross-file data-flow, absence checks see
only the diff. Compliance output is a prompt for human/CA/lawyer
verification against current law — not legal advice, not a certificate.
