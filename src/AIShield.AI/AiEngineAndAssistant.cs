using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.ML;
using Microsoft.ML.Data;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using PeNet;

namespace AIShield.AI;

public static class StaticFeatureExtractor
{
    private static readonly string[] SuspiciousApis = [
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
        "NtUnmapViewOfSection", "QueueUserAPC", "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
        "URLDownloadToFileA", "URLDownloadToFileW", "WinExec", "ShellExecuteA", "ShellExecuteW",
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "AdjustTokenPrivileges", "CryptEncrypt", "BCryptEncrypt"
    ];
    private static readonly string[] SuspiciousSections = ["UPX0", "UPX1", "UPX2", ".aspack", ".vmp0", ".vmp1", ".themida", ".packed", ".fsg"];
    private static readonly string[] ExecExts = [".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".pif"];

    public static StaticFileFeatures Extract(string filePath)
    {
        FileInfo fi = new(filePath);
        if (!fi.Exists) throw new FileNotFoundException("File not found.", filePath);

        string name = fi.Name;
        string ext = fi.Extension.ToLowerInvariant();
        string sha = PathGuard.ComputeSha256(filePath);
        double entropy = SliceEntropy(filePath, 0, 4 * 1024 * 1024);
        bool doubleExt = HasDoubleExtension(name);
        bool riskyDir = filePath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) || filePath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) || filePath.Contains(@"\Startup\", StringComparison.OrdinalIgnoreCase);

        bool hasVer = false; string? orig = null, company = null;
        try { var v = FileVersionInfo.GetVersionInfo(filePath); hasVer = !string.IsNullOrWhiteSpace(v.FileVersion); orig = v.OriginalFilename; company = v.CompanyName; } catch { }

        bool isPe = false, is64 = false, isDll = false, signed = false, sigValid = false, hasOverlay = false, badTs = false;
        string? signer = null; double maxSecEnt = entropy, v2r = 1.0; int secCount = 0, rwx = 0, badSec = 0, impF = 0, impD = 0; long overlay = 0; DateTimeOffset? compile = null;
        List<string> susImp = [], flags = [];

        if (doubleExt) flags.Add("Double extension masquerading pattern");
        if (riskyDir && ExecExts.Contains(ext)) flags.Add("Executable located in high-risk folder");

        if (PeFile.TryParse(filePath, out PeFile? pe) && pe is not null)
        {
            isPe = true; is64 = pe.Is64Bit; isDll = pe.IsDll;
            try
            {
                signed = pe.AuthenticodeInfo?.SignedHash is not null;
                if (signed)
                {
                    if (pe.AuthenticodeInfo?.SigningCertificate is X509Certificate2 c) signer = c.GetNameInfo(X509NameType.SimpleName, false);
                    sigValid = VerifyAuthenticodeWinTrust(filePath);
                }
            }
            catch { }

            if (pe.ImageSectionHeaders is not null)
            {
                secCount = pe.ImageSectionHeaders.Length; long maxEnd = 0; double tv = 0, tr = 0;
                foreach (var s in pe.ImageSectionHeaders)
                {
                    string sn = s.Name?.Trim('\0', ' ') ?? "";
                    if (SuspiciousSections.Contains(sn, StringComparer.OrdinalIgnoreCase)) { badSec++; flags.Add($"Packer section: {sn}"); }
                    uint ch = (uint)s.Characteristics;
                    if ((ch & 0x20000000u) != 0 && (ch & 0x80000000u) != 0) rwx++;
                    tv += s.VirtualSize; tr += s.SizeOfRawData;
                    long end = (long)s.PointerToRawData + s.SizeOfRawData; if (end > maxEnd) maxEnd = end;
                    if (s.SizeOfRawData > 0 && end <= fi.Length)
                        maxSecEnt = Math.Max(maxSecEnt, SliceEntropy(filePath, s.PointerToRawData, (int)Math.Min(s.SizeOfRawData, 1024 * 1024)));
                }
                if (tr > 0) v2r = tv / tr;
                if (maxEnd > 0 && fi.Length > maxEnd + 1024) { hasOverlay = true; overlay = fi.Length - maxEnd; }
            }
            if (rwx > 0) flags.Add($"{rwx} RWX section(s)");
            if (pe.ImportedFunctions is not null)
            {
                impF = pe.ImportedFunctions.Length;
                impD = pe.ImportedFunctions.Select(f => f.DLL).Where(d => !string.IsNullOrEmpty(d)).Distinct(StringComparer.OrdinalIgnoreCase).Count();
                susImp = pe.ImportedFunctions.Select(f => f.Name).Where(n => !string.IsNullOrEmpty(n) && SuspiciousApis.Contains(n, StringComparer.OrdinalIgnoreCase)).Select(n => n!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            }
            if (pe.ImageNtHeaders?.FileHeader is { } fh && fh.TimeDateStamp > 0)
            {
                try { compile = DateTimeOffset.FromUnixTimeSeconds(fh.TimeDateStamp); if (compile.Value.Year < 1995 || compile.Value > DateTimeOffset.UtcNow.AddDays(7)) { badTs = true; flags.Add("Unusual compile timestamp"); } }
                catch { badTs = true; }
            }
            if (!signed) flags.Add("No Authenticode digital signature");
            else if (!sigValid) flags.Add("Authenticode signature verification failed");
        }

        return new StaticFileFeatures
        {
            FilePath = filePath, FileName = name, Extension = ext, Sha256 = sha, FileSizeBytes = fi.Length,
            IsPortableExecutable = isPe, Is64Bit = is64, IsDll = isDll, IsSigned = signed, IsSignatureValid = sigValid, SignerSubject = signer,
            FileEntropy = Math.Round(entropy, 4), MaxSectionEntropy = Math.Round(maxSecEnt, 4), SectionCount = secCount,
            ExecutableWritableSectionCount = rwx, SuspiciousSectionNameCount = badSec, ImportedFunctionCount = impF, ImportedDllCount = impD,
            SuspiciousImportCount = susImp.Count, SuspiciousImports = susImp, HasDoubleExtension = doubleExt, IsInHighRiskLocation = riskyDir,
            HasOverlayData = hasOverlay, OverlaySizeBytes = overlay, VirtualToRawSizeRatio = Math.Round(v2r, 3),
            HasVersionInfo = hasVer, OriginalFilename = orig, CompanyName = company, HasSuspiciousTimestamp = badTs, CompileTimeUtc = compile, StructuralFlags = flags
        };
    }

    private static double SliceEntropy(string path, long offset, int maxLen)
    {
        using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (offset >= fs.Length) return 0;
        fs.Seek(offset, SeekOrigin.Begin);
        int toRead = (int)Math.Min(maxLen, fs.Length - offset);
        byte[] buf = new byte[Math.Min(toRead, 65536)]; long[] counts = new long[256]; long total = 0;
        while (total < toRead)
        {
            int r = fs.Read(buf, 0, (int)Math.Min(buf.Length, toRead - total));
            if (r <= 0) break;
            for (int i = 0; i < r; i++) counts[buf[i]]++;
            total += r;
        }
        if (total == 0) return 0;
        double e = 0; for (int i = 0; i < 256; i++) if (counts[i] > 0) { double p = (double)counts[i] / total; e -= p * Math.Log2(p); }
        return e;
    }

    private static bool HasDoubleExtension(string fileName)
    {
        string[] decoys = [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip"];
        string lower = fileName.ToLowerInvariant();
        return ExecExts.Contains(Path.GetExtension(lower)) && decoys.Contains(Path.GetExtension(Path.GetFileNameWithoutExtension(lower)));
    }

    private static bool VerifyAuthenticodeWinTrust(string filePath)
    {
        try
        {
            WINTRUST_FILE_INFO fi = new() { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = filePath };
            IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            try
            {
                Marshal.StructureToPtr(fi, ptr, false);
                WINTRUST_DATA wd = new() { cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(), dwUIChoice = 2, fdwRevocationChecks = 0, dwUnionChoice = 1, pFile = ptr, dwProvFlags = 0x00001000 };
                Guid action = new("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");
                return WinVerifyTrust(IntPtr.Zero, ref action, ref wd) == 0;
            }
            finally { Marshal.DestroyStructure<WINTRUST_FILE_INFO>(ptr); Marshal.FreeHGlobal(ptr); }
        }
        catch { return false; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct WINTRUST_FILE_INFO { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }
    [StructLayout(LayoutKind.Sequential)] private struct WINTRUST_DATA { public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings; }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);
}

public sealed class ClampPeFeatureRow
{
    public bool Label { get; set; }
    public float NumberOfSections { get; set; }
    public float SectionAlignmentOk { get; set; }
    public float FileAlignmentOk { get; set; }
    public float SizeOfImageOk { get; set; }
    public float SizeOfHeadersOk { get; set; }
    public float HasCheckSum { get; set; }
    public float Subsystem { get; set; }
    public float RelocsStripped { get; set; }
    public float DebugStripped { get; set; }
    public float IsDll { get; set; }
    public float DynamicBase { get; set; }
    public float NxCompat { get; set; }
    public float NoSeh { get; set; }
    public float TerminalServerAware { get; set; }
    public float SusSections { get; set; }
    public float NonSusSections { get; set; }
    public float EText { get; set; }
    public float EData { get; set; }
    public float LogFileSize { get; set; }
    public float EFile { get; set; }
    public float HasFileInfo { get; set; }
}

public sealed class ClampPePrediction
{
    public bool PredictedLabel { get; set; }
    public float Score { get; set; }
    public float Probability { get; set; }
}

public sealed class ClampModelManifest
{
    public string ModelName { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string Format { get; init; } = "MLNetZip";
    public string ModelFileName { get; init; } = string.Empty;
    public string ExpectedSha256 { get; init; } = string.Empty;
    public string License { get; init; } = string.Empty;
    public string Provenance { get; init; } = string.Empty;
    public int FeatureCount { get; init; } = 21;
    public double SuspiciousThreshold { get; init; } = 0.65;
    public double LikelyMaliciousThreshold { get; init; } = 0.85;
}

public sealed class OnnxThreatAnalyzer : IAiThreatAnalyzer, IDisposable
{
    private static readonly HashSet<string> BenignSectionNames = new([".text", ".data", ".rdata", ".idata", ".edata", ".rsrc", ".bss", ".crt", ".tls"], StringComparer.Ordinal);
    private readonly AIShieldStorageOptions _storage;
    private readonly ILogger<OnnxThreatAnalyzer> _logger;
    private readonly object _sync = new();
    private InferenceSession? _session;
    private AiModelManifest? _manifest;
    private PredictionEngine<ClampPeFeatureRow, ClampPePrediction>? _mlNetEngine;
    private ClampModelManifest? _clampManifest;
    private AiModelValidationResult _status = new(false, true, "Unavailable", "N/A", "N/A", "AI Protection Unavailable.");

    public OnnxThreatAnalyzer(AIShieldStorageOptions storage, ILogger<OnnxThreatAnalyzer> logger) { _storage = storage; _logger = logger; ReloadModel(); }
    public AiModelValidationResult GetModelStatus() { lock (_sync) return _status; }

    public AiModelValidationResult ReloadModel()
    {
        lock (_sync)
        {
            _session?.Dispose(); _session = null; _manifest = null;
            _mlNetEngine = null; _clampManifest = null;
            string modelsDir = _storage.EffectiveModelsReadDirectory;
            string onnxManifestPath = Path.Combine(modelsDir, "model.manifest.json");
            string clampManifestPath = Path.Combine(modelsDir, "clamp_model.manifest.json");

            // Priority 1: custom validated ONNX model (if explicitly deployed)
            if (File.Exists(onnxManifestPath))
            {
                try
                {
                    AiModelManifest? m = JsonSerializer.Deserialize<AiModelManifest>(File.ReadAllText(onnxManifestPath), new JsonSerializerOptions(JsonSerializerDefaults.Web));
                    if (m is null || string.IsNullOrWhiteSpace(m.ModelFileName) || string.IsNullOrWhiteSpace(m.License) || !PathGuard.IsValidSha256Hex(m.ExpectedSha256))
                        return _status = new(false, true, "Invalid manifest", "N/A", "Unknown", "Model manifest invalid or missing required fields.", onnxManifestPath);
                    if (m.FeatureCount != StaticFileFeatures.FeatureVectorLength)
                        return _status = new(false, true, m.ModelName, m.Version, m.License, $"Feature count mismatch (expected {StaticFileFeatures.FeatureVectorLength}).", onnxManifestPath);
                    string modelPath = Path.GetFullPath(Path.Combine(modelsDir, PathGuard.SanitizeFileName(m.ModelFileName)));
                    if (!PathGuard.IsSubPathOf(modelPath, modelsDir) || !File.Exists(modelPath))
                        return _status = new(false, true, m.ModelName, m.Version, m.License, "ONNX model file missing.", onnxManifestPath);
                    if (!string.Equals(PathGuard.ComputeSha256(modelPath), m.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                        return _status = new(false, true, m.ModelName, m.Version, m.License, "ONNX model SHA-256 integrity verification FAILED. Refusing to load.", onnxManifestPath);

                    using SessionOptions opts = new() { IntraOpNumThreads = 1, InterOpNumThreads = 1, GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_BASIC };
                    _session = new InferenceSession(modelPath, opts);
                    _manifest = m;
                    return _status = new(true, false, m.ModelName, m.Version, m.License, $"Validated ONNX model loaded ({m.ModelName} v{m.Version}).", onnxManifestPath);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "ONNX model load failed.");
                    return _status = new(false, true, "Load error", "N/A", "N/A", $"AI Protection Unavailable: {ex.Message}", onnxManifestPath);
                }
            }

            // Priority 2: bundled SHA-256-verified ML.NET ClaMP model (21 architecture-invariant PE features, CC BY 4.0)
            if (File.Exists(clampManifestPath))
            {
                try
                {
                    ClampModelManifest? cm = JsonSerializer.Deserialize<ClampModelManifest>(File.ReadAllText(clampManifestPath), new JsonSerializerOptions(JsonSerializerDefaults.Web));
                    if (cm is null || string.IsNullOrWhiteSpace(cm.ModelFileName) || string.IsNullOrWhiteSpace(cm.License) || !PathGuard.IsValidSha256Hex(cm.ExpectedSha256))
                        return _status = new(false, true, "Invalid manifest", "N/A", "Unknown", "ML.NET model manifest invalid.", clampManifestPath);
                    if (cm.FeatureCount != 21)
                        return _status = new(false, true, cm.ModelName, cm.Version, cm.License, $"ML.NET feature count mismatch (expected 21, got {cm.FeatureCount}).", clampManifestPath);
                    string modelPath = Path.GetFullPath(Path.Combine(modelsDir, PathGuard.SanitizeFileName(cm.ModelFileName)));
                    if (!PathGuard.IsSubPathOf(modelPath, modelsDir) || !File.Exists(modelPath))
                        return _status = new(false, true, cm.ModelName, cm.Version, cm.License, "ML.NET model file missing.", clampManifestPath);
                    if (!string.Equals(PathGuard.ComputeSha256(modelPath), cm.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                        return _status = new(false, true, cm.ModelName, cm.Version, cm.License, "ML.NET model SHA-256 integrity verification FAILED. Refusing to load.", clampManifestPath);

                    MLContext ml = new(42);
                    ITransformer trained = ml.Model.Load(modelPath, out _);
                    _mlNetEngine = ml.Model.CreatePredictionEngine<ClampPeFeatureRow, ClampPePrediction>(trained);
                    _clampManifest = cm;
                    return _status = new(true, false, cm.ModelName, cm.Version, cm.License, $"Validated local ML.NET model active ({cm.ModelName} v{cm.Version}, 21 PE features).", clampManifestPath);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "ML.NET ClaMP model load failed.");
                    return _status = new(false, true, "Load error", "N/A", "N/A", $"AI Protection Unavailable: {ex.Message}", clampManifestPath);
                }
            }

            _status = new(false, true, "Unavailable", "N/A", "N/A", "AI Protection Unavailable: no validated ONNX or ML.NET model installed. Signature scanning remains active; static PE heuristics available.", onnxManifestPath);
            return _status;
        }
    }

    public Task<AiAssessmentResult> AnalyzeFileAsync(string filePath, CancellationToken cancellationToken = default) => Task.Run(() =>
    {
        StaticFileFeatures f;
        try { f = StaticFeatureExtractor.Extract(filePath); }
        catch (Exception ex) { return new AiAssessmentResult { FilePath = filePath, Verdict = ThreatVerdict.Unknown, EngineLabel = "Error", RecommendedAction = ex.Message, Reasons = [ex.Message] }; }

        lock (_sync)
        {
            if (_session is not null && _manifest is not null)
            {
                try
                {
                    DenseTensor<float> tensor = new(f.ToNumericVector(), [1, StaticFileFeatures.FeatureVectorLength]);
                    using var res = _session.Run([NamedOnnxValue.CreateFromTensor(_manifest.InputTensorName, tensor)]);
                    float[] vals = (res.FirstOrDefault(r => r.Name == _manifest.OutputTensorName) ?? res.First()).AsEnumerable<float>().ToArray();
                    double score = Math.Clamp(vals.Length >= 2 ? vals[1] : (vals.Length == 1 ? vals[0] : 0), 0, 1);
                    return Build(filePath, f, score, DetectionEngine.AiOnnxModel, $"ONNX: {_manifest.ModelName} v{_manifest.Version}", _manifest.SuspiciousThreshold, _manifest.LikelyMaliciousThreshold, [.. f.StructuralFlags]);
                }
                catch { }
            }

            if (_mlNetEngine is not null && _clampManifest is not null && f.IsPortableExecutable)
            {
                try
                {
                    ClampPeFeatureRow? row = ExtractClampRow(filePath);
                    if (row is not null)
                    {
                        ClampPePrediction pred = _mlNetEngine.Predict(row);
                        double prob = Math.Clamp(double.IsFinite(pred.Probability) ? pred.Probability : 0, 0, 1);
                        List<string> reasons = [.. f.StructuralFlags, $"Local ML.NET model ({_clampManifest.ModelName} v{_clampManifest.Version}) probability: {prob:P1}."];
                        // Reduce false positives on validly Authenticode-signed OS/vendor binaries without blindly clearing threats
                        if (f.IsSigned && f.IsSignatureValid && prob < 0.92)
                        {
                            prob = Math.Round(prob * 0.5, 3);
                            reasons.Add($"Authenticode signature verified ({f.SignerSubject ?? "trusted signer"}); ML score damped.");
                        }
                        return Build(filePath, f, Math.Round(prob, 3), DetectionEngine.AiOnnxModel, $"ML.NET: {_clampManifest.ModelName} v{_clampManifest.Version}", _clampManifest.SuspiciousThreshold, _clampManifest.LikelyMaliciousThreshold, reasons);
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "ML.NET inference failed for {Path}", filePath); }
            }
        }

        double hs = ComputeHeuristicScore(f, out List<string> hReasons);
        return Build(filePath, f, hs, DetectionEngine.StaticHeuristic, _mlNetEngine is not null ? "Static PE heuristics (non-PE file)" : "AI Protection Unavailable (static PE heuristics)", 0.45, 0.78, hReasons);
    }, cancellationToken);

    private static ClampPeFeatureRow? ExtractClampRow(string path)
    {
        if (!PeFile.TryParse(path, out PeFile? pe) || pe?.ImageNtHeaders is null) return null;
        var fh = pe.ImageNtHeaders.FileHeader;
        var oh = pe.ImageNtHeaders.OptionalHeader;
        HashSet<string> names = new(StringComparer.Ordinal);
        double eText = 0, eData = 0;
        if (pe.ImageSectionHeaders is not null)
        {
            foreach (var s in pe.ImageSectionHeaders)
            {
                string sn = (s.Name ?? "").Split('\0')[0];
                names.Add(sn);
                if (sn == ".text") eText = ComputeSliceEntropy(path, s.PointerToRawData, s.SizeOfRawData);
                else if (sn == ".data") eData = ComputeSliceEntropy(path, s.PointerToRawData, s.SizeOfRawData);
            }
        }
        int nonSus = names.Count(BenignSectionNames.Contains);
        int sus = Math.Max(0, (pe.ImageSectionHeaders?.Length ?? 0) - nonSus);
        bool hasVi = false;
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(path);
            hasVi = !string.IsNullOrEmpty(vi.FileVersion) && !string.IsNullOrEmpty(vi.ProductVersion) &&
                    !string.IsNullOrEmpty(vi.ProductName) && !string.IsNullOrEmpty(vi.CompanyName);
        }
        catch { }
        ushort fc = (ushort)fh.Characteristics;
        ushort dc = (ushort)oh.DllCharacteristics;
        uint sa = oh.SectionAlignment, fa = oh.FileAlignment;
        bool faOk = sa >= 512 ? (fa % 2 == 0 && fa >= 512 && fa <= 65536) : fa == sa;
        long len = new FileInfo(path).Length;
        return new ClampPeFeatureRow
        {
            NumberOfSections = fh.NumberOfSections,
            SectionAlignmentOk = sa >= fa ? 1f : 0f,
            FileAlignmentOk = faOk ? 1f : 0f,
            SizeOfImageOk = sa > 0 && oh.SizeOfImage % sa == 0 ? 1f : 0f,
            SizeOfHeadersOk = fa > 0 && oh.SizeOfHeaders % fa == 0 ? 1f : 0f,
            HasCheckSum = oh.CheckSum > 0 ? 1f : 0f,
            Subsystem = (float)oh.Subsystem,
            RelocsStripped = (fc & 0x0001) != 0 ? 1f : 0f,
            DebugStripped = (fc & 0x0200) != 0 ? 1f : 0f,
            IsDll = (fc & 0x2000) != 0 ? 1f : 0f,
            DynamicBase = (dc & 0x0040) != 0 ? 1f : 0f,
            NxCompat = (dc & 0x0100) != 0 ? 1f : 0f,
            NoSeh = (dc & 0x0400) != 0 ? 1f : 0f,
            TerminalServerAware = (dc & 0x8000) != 0 ? 1f : 0f,
            SusSections = sus,
            NonSusSections = nonSus,
            EText = (float)eText,
            EData = (float)eData,
            LogFileSize = (float)Math.Log10(Math.Max(len, 1)),
            EFile = (float)ComputeSliceEntropy(path, 0, Math.Min(len, 4 * 1024 * 1024)),
            HasFileInfo = hasVi ? 1f : 0f
        };
    }

    private static double ComputeSliceEntropy(string path, long offset, long len)
    {
        if (len <= 0) return 0;
        using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (offset >= fs.Length) return 0;
        fs.Seek(offset, SeekOrigin.Begin);
        int toRead = (int)Math.Min(len, Math.Min(fs.Length - offset, 4 * 1024 * 1024));
        byte[] buf = new byte[Math.Min(toRead, 65536)]; long[] cnt = new long[256]; long tot = 0;
        while (tot < toRead) { int r = fs.Read(buf, 0, (int)Math.Min(buf.Length, toRead - tot)); if (r <= 0) break; for (int i = 0; i < r; i++) cnt[buf[i]]++; tot += r; }
        if (tot == 0) return 0;
        double e = 0; for (int i = 0; i < 256; i++) if (cnt[i] > 0) { double p = (double)cnt[i] / tot; e -= p * Math.Log2(p); }
        return e;
    }

    public static double ComputeHeuristicScore(StaticFileFeatures f, out List<string> reasons)
    {
        reasons = []; double s = 0;
        if (f.HasDoubleExtension) { s += 0.42; reasons.Add("Double extension masquerading pattern."); }
        if (f.IsPortableExecutable)
        {
            if (f.ExecutableWritableSectionCount > 0) { s += 0.22; reasons.Add("Writable + executable (RWX) PE section(s)."); }
            if (f.SuspiciousSectionNameCount > 0) { s += 0.20; reasons.Add("Packer/protector section names."); }
            if (f.MaxSectionEntropy >= 7.3) { s += 0.18; reasons.Add($"High section entropy ({f.MaxSectionEntropy:0.00}/8.0)."); }
            if (f.SuspiciousImportCount >= 3) { s += Math.Min(0.28, 0.06 * f.SuspiciousImportCount); reasons.Add($"Imports {f.SuspiciousImportCount} sensitive APIs."); }
            if (!f.IsSigned) { s += 0.08; reasons.Add("Unsigned executable."); }
            else if (!f.IsSignatureValid) { s += 0.28; reasons.Add("Digital signature failed validation."); }
            else { s -= 0.18; reasons.Add($"Valid signature ({f.SignerSubject ?? "signed"})."); }
            if (f.HasSuspiciousTimestamp) { s += 0.08; reasons.Add("Unusual compile timestamp."); }
            if (f.IsInHighRiskLocation && !f.IsSigned) { s += 0.10; reasons.Add("Unsigned executable in high-risk folder."); }
        }
        if (reasons.Count == 0) reasons.Add("No suspicious static indicators found (cannot guarantee safety alone).");
        return Math.Clamp(Math.Round(s, 3), 0, 1);
    }

    private static AiAssessmentResult Build(string path, StaticFileFeatures f, double score, DetectionEngine eng, string label, double sus, double mal, List<string> reasons)
    {
        ThreatVerdict v = score >= mal ? ThreatVerdict.LikelyMalicious : score >= sus ? ThreatVerdict.Suspicious : ThreatVerdict.NoThreatDetected;
        string rec = v == ThreatVerdict.NoThreatDetected
            ? "No static threat indicators found. This does not guarantee complete safety."
            : "Do not auto-delete solely on AI score. Verify with ClamAV / Microsoft Defender before quarantining.";
        return new() { FilePath = path, Sha256 = f.Sha256, Verdict = v, RiskScore = score, EngineUsed = eng, EngineLabel = label, RequiresAdditionalVerification = true, RecommendedAction = rec, Reasons = reasons, Features = f };
    }

    public void Dispose() { lock (_sync) { _session?.Dispose(); _session = null; } }
}

public sealed class SecurityAssistant : ISecurityAssistant
{
    private readonly IScanHistoryRepository _scans; private readonly IQuarantineRepository _quarantine;
    private readonly IDefenderIntegration _defender; private readonly IAiThreatAnalyzer _ai;

    public SecurityAssistant(IScanHistoryRepository scans, IQuarantineRepository quarantine, IDefenderIntegration defender, IAiThreatAnalyzer ai)
    { _scans = scans; _quarantine = quarantine; _defender = defender; _ai = ai; }

    public async Task<AssistantResponse> AskAsync(AssistantQuery query, CancellationToken cancellationToken = default)
    {
        var last = await _scans.GetLatestReportAsync(cancellationToken);
        var active = await _scans.GetActiveFindingsAsync(cancellationToken);
        var qItems = (await _quarantine.GetAllAsync(cancellationToken)).Count(e => e.Status == QuarantineStatus.Quarantined);
        var def = await _defender.GetStatusAsync(cancellationToken);
        var ai = _ai.GetModelStatus();
        string q = (query.Question ?? "").ToLowerInvariant();

        StringBuilder sb = new();
        if (q.Contains("quarantine")) sb.Append($"Quarantine vault holds {qItems} encrypted (.asq) item(s).");
        else if (q.Contains("defender") || q.Contains("windows")) sb.Append($"Microsoft Defender: {(def.AntivirusEnabled ? $"Active (sig {def.AntivirusSignatureVersion})" : "Inactive / unavailable")}. AI Shield coexists with Defender.");
        else if (q.Contains("ai") || q.Contains("model")) sb.Append(ai.StatusMessage);
        else if (q.Contains("scan")) sb.Append(last is null ? "No scan recorded yet." : $"Last scan: {last.ScanType} ({last.Status}) — {last.FilesScanned} scanned, {last.CacheHits} cached, {last.ThreatsDetected} threat(s) at {last.FilesPerSecond:0.#} files/s.");
        else sb.Append($"AI Shield offline summary: {active.Count} unresolved threat(s), {qItems} quarantined, last scan: {(last is null ? "None" : $"{last.ScanType} ({last.Status})")}, Defender: {(def.AntivirusEnabled ? "Active" : "Check Windows Security")}. Zero external AI APIs are used.");

        return new(sb.ToString(), "AI Shield 100% Local Offline Assistant",
            active.Count > 0 ? ["Open Quarantine or Scan to review findings."] : ["Run a Quick Scan or Smart Incremental Scan."], DateTimeOffset.UtcNow);
    }
}

public static class AiServiceCollectionExtensions
{
    public static IServiceCollection AddAIShieldAi(this IServiceCollection services)
    {
        services.AddSingleton<IAiThreatAnalyzer, OnnxThreatAnalyzer>();
        services.AddTransient<ISecurityAssistant, SecurityAssistant>();
        return services;
    }
}
