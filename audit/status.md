# R00.3a candidate — local tests passed, live gates open
Source SHA256: d235feba9c82dc0aeb244fca9cc64746d57a7a7b2d71cedad4c50b9fb7a39e7f
369 tests passed (363 adapted regression tests and 6 new tests), 4.615s. Temporary scan.yml used for legacy workflow tests and removed from deliverable. No real API or Telegram requests. No GitHub upload.
Changes: hourly-only scanner and probe loops; RATS exclusion; strict 100 candles and known status before signal; exact two Telegram templates with millisecond delay and compact volume. Generic historic fixtures remain. Old state is preserved; daily/RATS records are not dispatched by active scanner. No state migration or live parity certified.
Open: real short-history recovery without inventing candles; actual REST throughput/deadline tests; live scope classification/parity, P19-P22 reconstruction, dependency validation. No change to REST pacing constants; do not claim performance solved. Exclusions other than RATS require review. The example leverage wording is not a guarantee of safety.
Installed test packages: requests=2.32.5, urllib3=2.7.0, cryptography=46.0.4. Requirements unchanged; environment is not a clean deployment environment.
