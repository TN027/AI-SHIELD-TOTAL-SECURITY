# Privacy Policy

AI Shield Total Security is strictly **local-first with zero external analysis APIs**:

- **No account or API keys:** No sign-up, login, cloud account, external API keys, or user identity system.
- **No external threat-analysis or AI APIs:** Zero calls to remote malware reputation, URL lookup, LLM, or cloud inference services.
- **No telemetry:** AI Shield Total Security does not collect or send analytics, crash telemetry, filenames, hashes, browsing history, or usage statistics.
- **No ads or paywalls:** Zero advertisements, tracking pixels, coins, Firebase, or paid tiers.
- **Local storage only:** Settings, scan history, incremental `scan_cache`, logs, and encrypted `.asq` quarantine blobs reside solely on your computer (`%ProgramData%\AIShieldTotalSecurity` or `%LocalAppData%\AIShieldTotalSecurity`).
- **Log redaction:** Serilog applies `SecretRedactingEnricher` to scrub accidental token/header patterns from rolling log files.

## Official Local Definition & Release Downloads Only

1. **ClamAV Definition Updates (`freshclam`):** Connects to official ClamAV CDN mirrors (`database.clamav.net`) to download signed malware signature databases. Disable in Settings for fully air-gapped use.
2. **GitHub Releases Update Check:** Queries public release metadata over HTTPS only when you click **Check App Updates**. Unattended executable installation is disabled for unsigned builds.
