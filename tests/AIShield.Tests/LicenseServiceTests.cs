using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AIShield.Core.Models;
using AIShield.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace AIShield.Tests;

public sealed class LicenseServiceTests
{
    private static (string PrivPkcs8, string PubSpki) CreateEcdsaP256Pair()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (
            Convert.ToBase64String(ecdsa.ExportPkcs8PrivateKey()),
            Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo()));
    }

    private static string SignEs256Token(object payload, string privPkcs8B64)
    {
        byte[] payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        string payloadB64Url = ToBase64Url(payloadBytes);
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(Convert.FromBase64String(privPkcs8B64), out _);
        byte[] sig = ecdsa.SignData(
            Encoding.UTF8.GetBytes(payloadB64Url),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{payloadB64Url}.{ToBase64Url(sig)}";
    }

    private static string ToBase64Url(byte[] b)
        => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    [Fact]
    public void ComputeDeviceHash_IsDeterministic64Hex()
    {
        string h1 = LicenseService.ComputeDeviceHash("GUID-1|PC-A|AIShield.v1");
        string h2 = LicenseService.ComputeDeviceHash("GUID-1|PC-A|AIShield.v1");
        string h3 = LicenseService.ComputeDeviceHash("GUID-2|PC-A|AIShield.v1");
        Assert.Equal(64, h1.Length);
        Assert.Equal(h1, h2);
        Assert.NotEqual(h1, h3);
    }

    [Fact]
    public void VerifyEntitlementSignature_AcceptsValidAndRejectsTamperedOrWrongKeyOrMismatch()
    {
        var (priv, pub) = CreateEcdsaP256Pair();
        var (_, otherPub) = CreateEcdsaP256Pair();
        string dev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        var now = DateTimeOffset.UtcNow;

        string tok = SignEs256Token(new
        {
            v = 2,
            alg = "ES256",
            status = "active",
            plan = "lifetime",
            deviceId = dev
        }, priv);

        Assert.True(LicenseService.VerifyEntitlementSignature(tok, dev, pub, now));
        Assert.False(LicenseService.VerifyEntitlementSignature(tok, dev, otherPub, now));
        Assert.False(LicenseService.VerifyEntitlementSignature(tok, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", pub, now));
        Assert.False(LicenseService.VerifyEntitlementSignature(tok + "x", dev, pub, now));

        string expiredTok = SignEs256Token(new
        {
            v = 2,
            alg = "ES256",
            status = "active",
            plan = "custom",
            deviceId = dev,
            expiresAt = now.AddMinutes(-1).ToString("O")
        }, priv);
        Assert.False(LicenseService.VerifyEntitlementSignature(expiredTok, dev, pub, now));
    }

    [Fact]
    public async Task ApprovalFlow_PendingToApprovedToOfflineToRevokedAndMismatch()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "aishield-lic-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (priv, pub) = CreateEcdsaP256Pair();
            var opts = new AIShieldStorageOptions { DataRoot = tempDir, UseMachineDpapiScope = false };
            string devId = new LicenseService(opts, NullLogger<LicenseService>.Instance).GetDeviceId();
            string mode = "pending";

            var handler = new StubHandler(req =>
            {
                string path = req.RequestUri!.AbsolutePath;
                if (path.EndsWith("/activate") || path.EndsWith("/check-status"))
                {
                    if (mode == "pending")
                        return JsonResp(HttpStatusCode.Accepted, """{"ok":true,"code":"PENDING_APPROVAL","status":"pending_approval","message":"Waiting for approval"}""");
                    if (mode == "mismatch")
                        return JsonResp(HttpStatusCode.Conflict, """{"ok":false,"code":"DEVICE_MISMATCH","message":"Already bound"}""");
                    if (mode == "revoked")
                        return JsonResp(HttpStatusCode.Forbidden, """{"ok":false,"code":"REVOKED","message":"Revoked"}""");
                    if (mode == "offline")
                        throw new HttpRequestException("offline");

                    string tok = SignEs256Token(new { v = 2, alg = "ES256", status = "active", plan = "lifetime", deviceId = devId }, priv);
                    return JsonResp(HttpStatusCode.OK, $$"""{"ok":true,"code":"ACTIVE","status":"active","customerName":"Customer A","planType":"lifetime","expiresAt":null,"deviceId":"{{devId}}","signedToken":"{{tok}}"}""");
                }
                return JsonResp(HttpStatusCode.NotFound, """{"ok":false}""");
            });

            using var http = new HttpClient(handler);
            var svc = new LicenseService(opts, NullLogger<LicenseService>.Instance, http, "https://license.invalid", pub);

            // 1. Activate unbound license -> 202 Pending Approval
            var act = await svc.ActivateAsync("aish-1234-5678-9abc-defg");
            Assert.False(act.Ok);
            Assert.Equal(LicenseStatusKind.PendingApproval, act.Status);

            // 2. Admin approves device -> Check Approval Status returns 200 with ES256 entitlement
            mode = "approved";
            var chk = await svc.CheckApprovalStatusAsync();
            Assert.True(chk.Ok);
            Assert.Equal(LicenseStatusKind.Active, chk.Status);

            // 3. Offline restart stays valid via DPAPI + ECDSA P-256 signature verification
            mode = "offline";
            var off = await svc.VerifyStartupAsync();
            Assert.True(off.Ok);
            Assert.Equal(LicenseStatusKind.OfflineCachedValid, off.Status);

            // 4. Another PC / mismatch rejected
            mode = "mismatch";
            var mm = await svc.ActivateAsync("aish-1234-5678-9abc-defg");
            Assert.False(mm.Ok);
            Assert.Equal(LicenseStatusKind.DeviceMismatch, mm.Status);

            // 5. Server revocation blocks AND persists so offline stays blocked
            mode = "revoked";
            var rev = await svc.VerifyStartupAsync();
            Assert.False(rev.Ok);
            Assert.Equal(LicenseStatusKind.Revoked, rev.Status);

            mode = "offline";
            var offAfterRev = await svc.VerifyStartupAsync();
            Assert.False(offAfterRev.Ok);
            Assert.Equal(LicenseStatusKind.Revoked, offAfterRev.Status);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    private static HttpResponseMessage JsonResp(HttpStatusCode code, string json) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(fn(request));
    }
}
