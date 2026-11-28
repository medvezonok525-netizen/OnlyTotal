# OnlyTotal v1.0 — Android package analyzer

OnlyTotal is an **early static-analysis prototype**, not a certified antivirus. It analyzes APK, XAPK, APKS and AAB packages without executing them.

## Included
- Safe ZIP extraction with path traversal, file-count, expanded-size and compression-ratio limits.
- Package inventory, SHA-256 hashes, basic Android manifest permission extraction.
- Heuristic scans for risky permissions, suspicious file names, URLs/IPs, obfuscated strings and risky API indicators.
- Second-pass review and a transparent risk score.
- Optional online **hash reference** lookup via CIRCL hashlookup (a reference match is not a malware verdict). Only hashes are sent; the file itself is not uploaded to that service.
- Optional URLhaus checks for URLs found in package text. Only extracted URLs are submitted; no file upload. A URLhaus hit is added as an online threat indicator.
- UI with Detection and Details, scan history for current browser session, server ON/OFF toggle.

## Run locally (Windows / Linux / macOS)
1. Install Node.js 20 or newer.
2. Extract this ZIP.
3. Open a terminal in the `OnlyTotal` folder.
4. Run `npm install`.
5. Copy `.env.example` to `.env`; set a long random `ADMIN_TOKEN`.
6. Run `npm start`.
7. Open `http://localhost:8080`.

## Run with Docker
1. Install Docker.
2. Set `ADMIN_TOKEN` in `.env`.
3. Run `docker compose up -d --build`.
4. Open `http://localhost:8080`.

## Android use
The Android phone opens the website in Chrome. The analyzer runs on the server/container. A phone browser alone cannot host this Node.js service. For public access deploy this container to a VPS/container host with HTTPS. Do not expose the admin endpoint without changing the token and adding HTTPS.

## Important limits
- APK/XAPK/APKS/AAB are ZIP-based package formats. Some nested APKs are unpacked one level.
- AndroidManifest.xml is often binary AXML. This prototype extracts readable permission strings heuristically; it is not a full AXML parser. Add aapt2/baksmali integration for deeper manifest/DEX understanding.
- DEX is not fully decompiled. The engine extracts strings and checks static indicators; it does not emulate or execute app behavior.
- Online reputation is not a full internet search and may return no record. Unknown does **not** mean safe.
- False positives and false negatives are possible. A clean result means no configured indicators were found, not proof of safety.
- Do not upload private or confidential apps unless you accept sending their hashes/URLs to the configured reputation services.
- The uploaded archive is read from a temporary file and deleted after analysis. Extracted package contents are retained under `apps/<filename>.<extension>/` as requested; remove them manually when no longer needed.
- This is not a substitute for Google Play Protect or a commercial multi-engine service.

## Server controls
The ON/OFF switch disables and enables new scans in the app. It does not power off the underlying VPS. Actual server shutdown/start must be managed from the hosting provider's dashboard.
