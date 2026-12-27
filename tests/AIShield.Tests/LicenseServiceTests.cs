using System.Net;
using System.Text;
using AIShield.Core.Models;
using AIShield.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace AIShield.Tests;

public sealed class LicenseServiceTests
{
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
    public void ValidateCachedRecord_RejectsMissingExpiredRevokedSuspendedAndMismatch()
    {
        var now = DateTimeOffset.UtcNow;
        string dev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        Assert.Equal(LicenseStatusKind.Unactivated, LicenseService.ValidateCachedRecord(null, dev, now).Status);

        var activeLife = new LocalLicenseRecord
        {
            LicenseKey = "AISH-AAAA-BBBB-CCCC-DDDD",
            CustomerName = "Ravi Test",
            PlanType = "lifetime",
            Status = "active",
            DeviceId = dev,
            SignedToken = "tok.sig"
        };
        Assert.True(LicenseService.ValidateCachedRecord(activeLife, dev, now).Ok);
        Assert.Equal(LicenseStatusKind.DeviceMismatch, LicenseService.ValidateCachedRecord(activeLife, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", now).Status);

        var expired = new LocalLicenseRecord
        {
            LicenseKey = "AISH-AAAA-BBBB-CCCC-DDDD",
            PlanType = "custom",
            Status = "active",
            DeviceId = dev,
            ExpiresAtUtc = now.AddMinutes(-5),
            SignedToken = "tok.sig"
        };
        Assert.Equal(LicenseStatusKind.Expired, LicenseService.ValidateCachedRecord(expired, dev, now).Status);

        var revoked = new LocalLicenseRecord { LicenseKey = "K1", PlanType = "lifetime", Status = "revoked", DeviceId = dev, SignedToken = "t" };
        Assert.Equal(LicenseStatusKind.Revoked, LicenseService.ValidateCachedRecord(revoked, dev, now).Status);

        var suspended = new LocalLicenseRecord { LicenseKey = "K1", PlanType = "lifetime", Status = "suspended", DeviceId = dev, SignedToken = "t" };
        Assert.Equal(LicenseStatusKind.Suspended, LicenseService.ValidateCachedRecord(suspended, dev, now).Status);
    }

    [Fact]
    public async Task ActivateAndVerify_RoundTripsDpapiCacheAndHandlesRevocation()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "aishield-lic-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var opts = new AIShieldStorageOptions { DataRoot = tempDir, UseMachineDpapiScope = false };
            string mode = "active";
            var handler = new StubHandler(req =>
            {
                string path = req.RequestUri!.AbsolutePath;
                if (path.EndsWith("/activate") || path.EndsWith("/verify"))
                {
                    if (mode == "revoked")
                        return JsonResp(HttpStatusCode.Forbidden, """{"ok":false,"code":"REVOKED","message":"License revoked"}""");
                    if (mode == "offline")
                        throw new HttpRequestException("offline");
                    return JsonResp(HttpStatusCode.OK, $$"""{"ok":true,"status":"active","licenseKey":"AISH-1234-5678-9ABC-DEFG","customerName":"Test Customer","planType":"lifetime","expiresAt":null,"deviceId":"{{new LicenseService(opts, NullLogger<LicenseService>.Instance).GetDeviceId()}}","signedToken":"abc.def"}""");
                }
                return JsonResp(HttpStatusCode.NotFound, """{"ok":false}""");
            });

            using var http = new HttpClient(handler);
            var svc = new LicenseService(opts, NullLogger<LicenseService>.Instance, http, "https://license.invalid");

            var act = await svc.ActivateAsync("aish-1234-5678-9abc-defg");
            Assert.True(act.Ok);
            Assert.Equal(LicenseStatusKind.Active, act.Status);
            Assert.True(File.Exists(Path.Combine(tempDir, "Config", "license.dat")));

            // Offline fallback allowed for active lifetime DPAPI-cached license
            mode = "offline";
            var off = await svc.VerifyStartupAsync();
            Assert.True(off.Ok);
            Assert.Equal(LicenseStatusKind.OfflineCachedValid, off.Status);

            // Server revocation blocks startup AND persists revoked state so offline restart stays blocked
            mode = "revoked";
            var rev = await svc.VerifyStartupAsync();
            Assert.False(rev.Ok);
            Assert.Equal(LicenseStatusKind.Revoked, rev.Status);

            mode = "offline";
            var afterRevOff = await svc.VerifyStartupAsync();
            Assert.False(afterRevOff.Ok);
            Assert.Equal(LicenseStatusKind.Revoked, afterRevOff.Status);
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
