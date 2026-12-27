namespace AIShield.Core.Models;

public sealed class StaticFileFeatures
{
    public string FilePath { get; init; } = string.Empty;
    public string FileName { get; init; } = string.Empty;
    public string Extension { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public long FileSizeBytes { get; init; }
    public bool IsPortableExecutable { get; init; }
    public bool Is64Bit { get; init; }
    public bool IsDll { get; init; }
    public bool IsSigned { get; init; }
    public bool IsSignatureValid { get; init; }
    public string? SignerSubject { get; init; }
    public double FileEntropy { get; init; }
    public double MaxSectionEntropy { get; init; }
    public int SectionCount { get; init; }
    public int ExecutableWritableSectionCount { get; init; }
    public int SuspiciousSectionNameCount { get; init; }
    public int ImportedFunctionCount { get; init; }
    public int ImportedDllCount { get; init; }
    public int SuspiciousImportCount { get; init; }
    public IReadOnlyList<string> SuspiciousImports { get; init; } = [];
    public bool HasDoubleExtension { get; init; }
    public bool IsInHighRiskLocation { get; init; }
    public bool HasOverlayData { get; init; }
    public long OverlaySizeBytes { get; init; }
    public double VirtualToRawSizeRatio { get; init; }
    public bool HasVersionInfo { get; init; }
    public string? OriginalFilename { get; init; }
    public string? CompanyName { get; init; }
    public bool HasSuspiciousTimestamp { get; init; }
    public DateTimeOffset? CompileTimeUtc { get; init; }
    public IReadOnlyList<string> StructuralFlags { get; init; } = [];

    public float[] ToNumericVector() =>
    [
        (float)Math.Log10(Math.Max(FileSizeBytes, 1)),
        IsPortableExecutable ? 1f : 0f, Is64Bit ? 1f : 0f, IsDll ? 1f : 0f, IsSigned ? 1f : 0f, IsSignatureValid ? 1f : 0f,
        (float)FileEntropy, (float)MaxSectionEntropy, SectionCount, ExecutableWritableSectionCount, SuspiciousSectionNameCount,
        ImportedFunctionCount, ImportedDllCount, SuspiciousImportCount, HasDoubleExtension ? 1f : 0f, IsInHighRiskLocation ? 1f : 0f,
        HasOverlayData ? 1f : 0f, (float)Math.Log10(Math.Max(OverlaySizeBytes, 1)), (float)Math.Clamp(VirtualToRawSizeRatio, 0.0, 100.0),
        HasVersionInfo ? 1f : 0f, HasSuspiciousTimestamp ? 1f : 0f
    ];

    public const int FeatureVectorLength = 21;
}

public sealed class AiModelManifest
{
    public string ModelName { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string ModelFileName { get; init; } = string.Empty;
    public string ExpectedSha256 { get; init; } = string.Empty;
    public string License { get; init; } = string.Empty;
    public string Provenance { get; init; } = string.Empty;
    public string InputTensorName { get; init; } = "features";
    public string OutputTensorName { get; init; } = "probabilities";
    public int FeatureCount { get; init; } = StaticFileFeatures.FeatureVectorLength;
    public double SuspiciousThreshold { get; init; } = 0.55;
    public double LikelyMaliciousThreshold { get; init; } = 0.80;
    public string? TrainingDatasetDescription { get; init; }
    public double? ReportedFalsePositiveRate { get; init; }
    public DateTimeOffset? CreatedAtUtc { get; init; }
}

public sealed record AiModelValidationResult(bool IsModelLoaded, bool IsUsingHeuristicFallback, string ModelName, string ModelVersion, string License, string StatusMessage, string? ManifestPath = null);

public sealed class AiAssessmentResult
{
    public string FilePath { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public ThreatVerdict Verdict { get; init; } = ThreatVerdict.Unknown;
    public double RiskScore { get; init; }
    public DetectionEngine EngineUsed { get; init; } = DetectionEngine.StaticHeuristic;
    public string EngineLabel { get; init; } = "AI Protection Unavailable (static heuristics only)";
    public bool RequiresAdditionalVerification { get; init; } = true;
    public string RecommendedAction { get; init; } = string.Empty;
    public IReadOnlyList<string> Reasons { get; init; } = [];
    public StaticFileFeatures? Features { get; init; }
    public DateTimeOffset AnalyzedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record AssistantQuery(string Question);
public sealed record AssistantResponse(string Answer, string SourceEngine, IReadOnlyList<string> SuggestedActions, DateTimeOffset GeneratedAtUtc);
