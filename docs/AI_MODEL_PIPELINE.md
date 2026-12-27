# AI Model Pipeline & Validation

AI Shield Total Security does **not** bundle an unverified or unknown-provenance malware model and makes **zero** cloud AI API calls. When no validated ONNX model exists at `%ProgramData%\AIShieldTotalSecurity\models\model.manifest.json`, the application honestly displays:

> **AI Protection Unavailable (using transparent local static PE heuristics only)**

## Verified Third-Party ONNX Model Evaluation (Honest Blocker)

An open-source Apache-2.0 pre-trained PE malware ONNX model (`cycloevan/ember-model` on Hugging Face) was reviewed. It expects a **2,568-element EMBER2024 feature vector** produced by the Python `thrember`/LIEF extractor — **not** the 21-element C# `StaticFileFeatures` vector implemented in this solution. Bundling it without an exact 2,568-feature extractor parity implementation would produce meaningless predictions. Per strict integrity rules, it is **not bundled**, and AI Detection remains honestly reported as **Unavailable** until a feature-compatible validated model is provided or trained.

## Feature Vector (21 Numeric Features)

Produced deterministically by `StaticFeatureExtractor.Extract(filePath).ToNumericVector()`:
1. `LogFileSize` (`log10(max(bytes, 1))`)
2. `IsPortableExecutable` (0/1)
3. `Is64Bit` (0/1)
4. `IsDll` (0/1)
5. `IsSigned` (0/1)
6. `IsSignatureValid` (0/1)
7. `FileEntropy` (0..8)
8. `MaxSectionEntropy` (0..8)
9. `SectionCount`
10. `ExecutableWritableSectionCount`
11. `SuspiciousSectionNameCount`
12. `ImportedFunctionCount`
13. `ImportedDllCount`
14. `SuspiciousImportCount`
15. `HasDoubleExtension` (0/1)
16. `IsInHighRiskLocation` (0/1)
17. `HasOverlayData` (0/1)
18. `LogOverlaySize`
19. `VirtualToRawSizeRatio`
20. `HasVersionInfo` (0/1)
21. `HasSuspiciousTimestamp` (0/1)

## Training Using ML.NET (No Live Malware Execution)

Use a legally obtained **static feature CSV** (column 0 = boolean `Label`, columns 1–21 = features above; e.g., features derived offline in an isolated research environment or lawful academic tabular datasets such as EMBER/BODMAS tabular features):

```csharp
var pipeline = new AIShield.AI.ModelTrainingPipeline();
var eval = pipeline.TrainFromFeatureCsv(
    csvPath: "features.csv",
    outputDirectory: "trained_model",
    datasetDescription: "Documented lawful static feature dataset",
    license: "MIT");
```

This outputs:
- `aishield_mlnet_model.zip`
- `aishield_mlnet_model.manifest.json` (SHA-256, accuracy, precision, recall, F1, AUC, false-positive rate)

## Deploying a Validated Local ONNX Model

Export your trained classifier to ONNX expecting float32 input `[1, 21]` and probability output `[1, 2]`, then place both `<model>.onnx` and `model.manifest.json` into `%ProgramData%\AIShieldTotalSecurity\models\` with matching `expectedSha256`, `license`, `provenance`, and `featureCount: 21`. Click **Reload Model** in Protection → AI Threat Detection.
