# BingX RSI 6 Scanner V2 — R00.3a candidate
NOT PRODUCTION. Rebuilt from R00.1; not recovered P22 source.
1h only, Wilder RSI-6, LONG <=5, SHORT >=98, RATS-USDT excluded, 100 consecutive candles required, unknown candle boundary rejected. Telegram final template updated; Pending until acknowledgement; 10X (safety) is display text only, not a safety claim. No order execution.
Offline test procedure: in an isolated copy only, create `.github/workflows/scan.yml` from `docs/P16_production_scan.yml.disabled` for historical workflow assertions, run `python -m unittest discover -s tests -q`, then remove the temporary workflow. Do not commit or activate the workflow. Historical generic validators and archived state fixtures may retain 1d support; active scanner and pilot loops are hourly only.
No real market/Telegram test, P18.1 history repair, throughput certification, or production approval yet.
