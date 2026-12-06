# Project recovery and engineering handoff

Status: R00.3a candidate; NOT PRODUCTION. This document is a handoff, not evidence that the recovered source archive has been imported.

## Shared workflow
GitHub is the source of truth. ChatGPT coordinates engineering review and may use authorized GitHub write actions. Codex works against this same repository and the recovery branch, not a separate empty repository. Before starting a change, fetch the latest branch and inspect the actual commit. Use separate feature branches and pull requests for subsequent changes. Never force-push or replace unrelated files. Report the exact commit SHA, changed paths, test commands, test results and remaining blockers. Do not merge into main without acceptance.

## Approved requirements
- Python, BingX USDT perpetual contracts; REST as baseline and later validated WebSocket integration.
- Wilder RSI length 6, close prices, hourly candles only. LONG <= 5; SHORT >= 98. No daily timeframe.
- Target 100 validated candles; no fabricated data, no silent coverage gaps. Exclude RATS-USDT.
- Telegram private bot and VIP channel use the same approved template, below. Compute RSI internally, do not display it. Timing and volume must be measured, not invented. The leverage line is user-requested display text, not a safety guarantee.
- Preserve duplicate prevention, state persistence, API pacing, authorized manual forwarding, and credential security.
- No production scanner schedule, live Telegram sends, paid services, API spending, or production secrets during recovery without explicit approval.

## Approved message example (synthetic)
```
BingX (VIP trading coins)
Coin: BTC-USDT

Timeframe: 1H
Signal: LONG 🟢
LEVERAGE : 10X (safety)
Price: 85,420.50 USDT

Detection Time: 16:20:01.125
Send Time: 16:20:01.480
Total Delay: 355 ms

24H Volume: 125.50M USDT
Candle Status: Live

Developer: Alhakimi
```
SHORT uses SHORT 🔴, otherwise same format.

## Recovery gate
The expected archive is BingX_R00_3a_Candidate_NOT_PRODUCTION.zip, 49 entries including source, disabled workflow templates and audit evidence. Prior reported local test result: 369/369; not independently validated on GitHub. Do not claim the archive exists on GitHub until it is imported and checked against its SHA-256 manifest. Keep workflow templates disabled. After verified import, reproduce offline tests in a controlled environment, then address missing candle backfill, REST pacing and measured coverage. P18.1–P22 original corrections are not assumed recovered. Do not mark any phase passed based on old reports alone.
