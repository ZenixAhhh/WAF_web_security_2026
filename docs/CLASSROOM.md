# ModSecurity in 15 minutes

## 0–2 min · What is a WAF?

Open the classroom website and point out the three request buttons. Ask the audience to predict what will change when the gateway switches from observation to enforcement.

A web application firewall inspects HTTP data such as the request path, headers, parameters and body. A network port alone cannot tell us whether a search parameter resembles HTML markup or database syntax. The lab shows the difference by sending the same three requests through two paths.

## 2–4 min · Architecture and installation

```mermaid
flowchart TD
    B[Browser or terminal] --> G[Nginx reverse proxy]
    G --> M[ModSecurity connector and engine]
    C[OWASP CRS and classroom rule] --> M
    M -->|Allow| A[Express website]
    M -->|Deny| D[HTTP 403]
    M --> L[JSON audit log]
    B -. Direct baseline .-> A
```

The image in `gateway/Dockerfile` includes Nginx, its ModSecurity connector, the v3 library and CRS. The build copies our site configuration and local rules. The startup script renders the selected mode, thresholds and profile. Docker Compose starts the backend dependencies and waits for a healthy application before starting the proxy.

Show the output of `make status` and the live `nginx -t` check in stage 00. Explain that a healthy process proves readiness. The later request IDs and matched rules establish that inspection is active. The local website uses HTTP on loopback.

## 4–6 min · Follow one transaction

At stage 01, show that all three requests return the same HTML through the direct port. The terminal verifies the returned page and correlation header. A 200 on this path only establishes that the website served the page.

ModSecurity processes request headers in phase 1 and request data in phase 2. Phases 3 and 4 cover response headers and the response body when enabled. Phase 5 handles logging. With anomaly scoring, individual CRS matches can contribute points. An inbound evaluation checks the total against the configured limit. The classroom default is 5.

## 6–8 min · Build a rule in plain language

Stage 02a prints the exact file loaded from the running gateway. Read it in this order.

| Component | Classroom example | Meaning |
| --- | --- | --- |
| Target | REQUEST_FILENAME | Check the path of the lesson page. |
| Operator | @streq | Require the exact value. |
| ID and phase | 1000200, phase 1 | Identify the rule and inspect headers early. |
| Transformation | t:none | Use the supplied value without extra transformations. |
| Conditions | chain and REQUEST_HEADERS:X-Classroom | Also require the classroom marker. |
| Actions | pass, log, auditlog | Record a match and continue inspection. No score is added by this example. |

Compare the normal and marked rows. Both are expected to return 200. Only the marked request should list 1000200. This is the locally authored rule. The XSS and SQL injection detections in the next stage come from OWASP CRS.

## 8–12 min · Compare XSS and SQL injection evidence

XSS occurs when an application causes the browser to interpret untrusted data as executable content. SQL injection occurs when input changes the intended structure of a database statement. Context-aware output encoding and parameterized queries remain essential.

The website reads fixed examples as text. One is a non-executable JSON data element and one is a textbook query. Neither is executed. Explain that the WAF observes patterns without knowing the complete meaning of an application input.

1. In stage 02b, find the 941 family for markup and the 942 family for database syntax. Identify rule 949110 separately as the threshold evaluation. Show the audit ID beside each row.
2. In stage 03, compare the same three requests. Keep the normal page as a control. Check the HTTP status, action and rule family together.
3. At the final pause, click the website buttons. Match the request ID below the buttons to the first eight characters in `make observe`. The protected page should show 200, 403 and 403. Enter restores the original settings.

If a service is unavailable or an expected family is absent, report the failed check. Do not infer a rule match from the HTTP code alone.

## 12–14 min · Optional false-positive tuning

Run `make tuning`. The two normal search queries belong to a separate route. C0 blocks them at the default threshold. C1 scopes exclusions to the search parameter, so the two searches can load. Verify that the normal page still loads and that the two static-page examples still match their respective families. The two search results cannot establish a general false-positive rate.

## 14–15 min · Conclusion

State the measured result and its limits. The site returned the same baseline page, the engine logged both pattern families in DetectionOnly, and the gateway intervened in blocking mode. No database query or user-supplied JavaScript was executed. The goal is to explain inspection and enforcement on this page.

## References

- [ModSecurity v3 Reference Manual](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v3.x%29)
- [OWASP CRS anomaly scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/)
- [ModSecurity connector for Nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx)
