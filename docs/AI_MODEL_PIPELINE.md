# AI Model Pipeline & Validation (v1.2.0)

AI Shield Total Security runs **100% locally** on CPU with zero external AI APIs, zero GPU requirement, and zero telemetry. It never auto-deletes a file solely on an AI prediction.

## Bundled Validated Local Model: `AIShield-ClaMP-MLNet-SDCA` (v1.2.0)

- **Format:** ML.NET `.zip` (`models/aishield_clamp_mlnet.zip`, `5,278` bytes) loaded via `Microsoft.ML` `4.0.2`.
- **SHA-256:** `60712b41af624a50e066048784c40bdab6fd8c8ceae5d48b0748874a36f68beb` (verified before every load; tampered files are rejected).
- **Dataset:** `ClaMP_Integrated-5184.csv` — **5,210 real Windows PE samples** (`2,722` malware + `2,488` benign), peer-reviewed open benchmark by **Ajit Kumar, K.S. Kuppusamy, and G. Aghila** (**CC BY 4.0**). Source: `https://github.com/urwithajit9/ClaMP`.
- **Trainer:** `Microsoft.ML.Trainers.SdcaLogisticRegression` with MinMax normalization, stratified 80/20 split (`seed = 42`), **zero live malware execution**.
- **21 Architecture- & Version-Invariant Features** (exact parity with `ClaMP` `integrated_features_extraction.py` via `PeNet 5.0.0`, excluding temporal/PE32-only fields such as `CreationYear < 2016`, `BaseOfData`, `MajorLinkerVersion`, `MajorOperatingSystemVersion`, `Machine`):
  `NumberOfSections`, `SectionAlignmentOk`, `FileAlignmentOk`, `SizeOfImageOk`, `SizeOfHeadersOk`, `HasCheckSum`, `Subsystem`, `RelocsStripped`, `DebugStripped`, `IsDll`, `DynamicBase`, `NxCompat`, `NoSeh`, `TerminalServerAware`, `SusSections`, `NonSusSections`, `E_text`, `E_data`, `LogFileSize`, `E_file`, `HasFileInfo`.

### Measured Evaluation Metrics

| Metric | Value (Stratified Holdout, `n = 1,043`: 545 malware / 498 benign) |
|---|---|
| Accuracy (`@0.50`) | **95.11%** (`TP=523, TN=469, FP=29, FN=22`) |
| Precision (`@0.50`) | **94.75%** |
| Recall / Detection Rate (`@0.50`) | **95.96%** |
| F1 Score (`@0.50`) | **95.35%** |
| ROC AUC | **0.984** |
| Holdout FPR (`@0.50`) | **5.82%** |
| Detection Rate / FPR at Suspicious threshold (`0.65`) | **91.74% / 2.61%** |
| Detection Rate / FPR at Likely Malicious threshold (`0.85`) | **75.96% / 1.41%** |
| Real Windows 11 Benign EXE Probe (`55` System32 + app binaries) | **0 / 55 flagged** (`maxProb = 0.280`) |
| Avg End-to-End Inference Speed (incl. `PeNet` + entropy) | **16.00 ms / file** |
| RAM Delta (trainer + loaded model) | **~1.41 MB** |

### Known Limitations
- `ClaMP` was compiled primarily from 1992–2012 PE32 executables; modern packed or signed 64-bit malware families may exhibit different header profiles.
- Validly Authenticode-signed executables apply conservative score damping (`×0.5` when `< 0.92`) to reduce false alarms, and **AI results are advisory only** — confirmed remediation relies on ClamAV, YARA, local SHA-256 signatures, or Microsoft Defender.
- `cycloevan/ember-model` (2,568-feature EMBER2024 ONNX model) remains unbundled because it requires Python `thrember`/LIEF feature parity.

## Custom ONNX Models

If you deploy a feature-compatible `[1, 21]` float32 ONNX model + `model.manifest.json` into `%ProgramData%\AIShield\Models\`, `OnnxThreatAnalyzer` prioritizes it over the bundled ML.NET model after verifying its SHA-256 hash.
