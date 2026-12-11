# Cybersecurity field manual

A hands-on cybersecurity course in a single web page, from networking basics to advanced topics.

- Interactive labs: packet builder, TCP handshake stepper, simulated terminal, packet capture challenge, subnet drill, quizzes.
- Every lesson cites primary sources (IETF RFCs, NIST, CISA, MITRE, OWASP, official tool docs).
- Live feeds load fresh each time the page is opened (nothing runs in the background):
  - CISA Known Exploited Vulnerabilities, from CISA's official [kev-data](https://github.com/cisagov/kev-data) repository
  - NIST National Vulnerability Database API 2.0 (critical CVEs from the last 7 days)
  - MITRE ATT&CK release versions from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data)

All labs are simulated and use documentation (RFC 5737) or private addresses. No progress or personal data is stored.

## Publishing a change

Bump the `?v=` number on the three asset links in `index.html` whenever any file changes.
Modules load with the same number, so a visitor never mixes old and new files.
When a visitor opens the page, the engine checks the live index.html (bypassing caches) and reloads once if its own copy is older, so updates appear on the next visit.
