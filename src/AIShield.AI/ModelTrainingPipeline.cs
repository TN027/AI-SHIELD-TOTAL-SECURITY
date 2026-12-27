using System.Text.Json;
using AIShield.Core.Models;
using AIShield.Core.Security;
using Microsoft.ML;
using Microsoft.ML.Data;

namespace AIShield.AI;

public sealed class MalwareFeatureRow
{
    [LoadColumn(0)] public bool Label { get; set; }
    [LoadColumn(1)] public float LogFileSize { get; set; }
    [LoadColumn(2)] public float IsPe { get; set; }
    [LoadColumn(3)] public float Is64Bit { get; set; }
    [LoadColumn(4)] public float IsDll { get; set; }
    [LoadColumn(5)] public float IsSigned { get; set; }
    [LoadColumn(6)] public float IsSigValid { get; set; }
    [LoadColumn(7)] public float FileEntropy { get; set; }
    [LoadColumn(8)] public float MaxSectionEntropy { get; set; }
    [LoadColumn(9)] public float SectionCount { get; set; }
    [LoadColumn(10)] public float RwxSectionCount { get; set; }
    [LoadColumn(11)] public float SuspiciousSectionNameCount { get; set; }
    [LoadColumn(12)] public float ImportedFunctionCount { get; set; }
    [LoadColumn(13)] public float ImportedDllCount { get; set; }
    [LoadColumn(14)] public float SuspiciousImportCount { get; set; }
    [LoadColumn(15)] public float HasDoubleExtension { get; set; }
    [LoadColumn(16)] public float IsInHighRiskLocation { get; set; }
    [LoadColumn(17)] public float HasOverlayData { get; set; }
    [LoadColumn(18)] public float LogOverlaySize { get; set; }
    [LoadColumn(19)] public float VirtualToRawRatio { get; set; }
    [LoadColumn(20)] public float HasVersionInfo { get; set; }
    [LoadColumn(21)] public float HasSuspiciousTimestamp { get; set; }
}

public sealed record ModelTrainingEvaluation(string ModelPath, string ManifestPath, string ModelSha256, int SampleCount, double Accuracy, double Precision, double Recall, double F1Score, double AreaUnderRocCurve, double FalsePositiveRate);

public sealed class ModelTrainingPipeline
{
    public ModelTrainingEvaluation TrainFromFeatureCsv(string csvPath, string outputDirectory, string datasetDescription, string license = "MIT", int seed = 42)
    {
        if (!File.Exists(csvPath)) throw new FileNotFoundException("Training CSV dataset not found.", csvPath);
        Directory.CreateDirectory(outputDirectory);
        MLContext ml = new(seed);
        IDataView data = ml.Data.LoadFromTextFile<MalwareFeatureRow>(csvPath, hasHeader: true, separatorChar: ',');
        var split = ml.Data.TrainTestSplit(data, testFraction: 0.2, seed: seed);
        string[] cols = [
            nameof(MalwareFeatureRow.LogFileSize), nameof(MalwareFeatureRow.IsPe), nameof(MalwareFeatureRow.Is64Bit),
            nameof(MalwareFeatureRow.IsDll), nameof(MalwareFeatureRow.IsSigned), nameof(MalwareFeatureRow.IsSigValid),
            nameof(MalwareFeatureRow.FileEntropy), nameof(MalwareFeatureRow.MaxSectionEntropy), nameof(MalwareFeatureRow.SectionCount),
            nameof(MalwareFeatureRow.RwxSectionCount), nameof(MalwareFeatureRow.SuspiciousSectionNameCount), nameof(MalwareFeatureRow.ImportedFunctionCount),
            nameof(MalwareFeatureRow.ImportedDllCount), nameof(MalwareFeatureRow.SuspiciousImportCount), nameof(MalwareFeatureRow.HasDoubleExtension),
            nameof(MalwareFeatureRow.IsInHighRiskLocation), nameof(MalwareFeatureRow.HasOverlayData), nameof(MalwareFeatureRow.LogOverlaySize),
            nameof(MalwareFeatureRow.VirtualToRawRatio), nameof(MalwareFeatureRow.HasVersionInfo), nameof(MalwareFeatureRow.HasSuspiciousTimestamp)
        ];
        var model = ml.Transforms.Concatenate("Features", cols)
            .Append(ml.Transforms.NormalizeMinMax("Features"))
            .Append(ml.BinaryClassification.Trainers.SdcaLogisticRegression(nameof(MalwareFeatureRow.Label), "Features"))
            .Fit(split.TrainSet);
        var metrics = ml.BinaryClassification.Evaluate(model.Transform(split.TestSet), nameof(MalwareFeatureRow.Label));
        long fp = metrics.ConfusionMatrix.Counts.Count >= 2 ? (long)metrics.ConfusionMatrix.Counts[0][1] : 0;
        long tn = metrics.ConfusionMatrix.Counts.Count >= 2 ? (long)metrics.ConfusionMatrix.Counts[0][0] : 0;
        double fpr = fp + tn > 0 ? (double)fp / (fp + tn) : 0;

        string modelFile = Path.Combine(outputDirectory, "aishield_mlnet_model.zip");
        ml.Model.Save(model, split.TrainSet.Schema, modelFile);
        string sha = PathGuard.ComputeSha256(modelFile);
        string manifestFile = Path.Combine(outputDirectory, "aishield_mlnet_model.manifest.json");
        File.WriteAllText(manifestFile, JsonSerializer.Serialize(new { ModelName = "AIShield-MLNet-SDCA", Version = "1.0.0", ModelSha256 = sha, License = license, DatasetDescription = datasetDescription, FeatureCount = StaticFileFeatures.FeatureVectorLength, metrics.Accuracy, metrics.PositivePrecision, metrics.PositiveRecall, metrics.F1Score, metrics.AreaUnderRocCurve, FalsePositiveRate = fpr }, new JsonSerializerOptions { WriteIndented = true }));
        return new(modelFile, manifestFile, sha, File.ReadLines(csvPath).Skip(1).Count(l => !string.IsNullOrWhiteSpace(l)), metrics.Accuracy, metrics.PositivePrecision, metrics.PositiveRecall, metrics.F1Score, metrics.AreaUnderRocCurve, fpr);
    }
}
