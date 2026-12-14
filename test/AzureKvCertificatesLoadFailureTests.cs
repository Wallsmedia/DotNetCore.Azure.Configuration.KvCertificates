//   \\      /\  /\\
//  o \\ \  //\\// \\
//  |  \//\//       \\
// Copyright (c) i-Wallsmedia 2025 Alex & Artem Paskhin All rights reserved.

// Licensed to the .NET Foundation under one or more agreements.
// See the LICENSE file in the project root for more information.

using Azure;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using DotNetCore.Azure.Configuration.KvCertificates.Tests.Helpers;
using Moq;
using System;
using System.Linq;
using System.Threading.Tasks;
using Xunit;

// The mocks are set up for the default cancellation token, so the calls must not pass the test one.
#pragma warning disable xUnit1051

namespace DotNetCore.Azure.Configuration.KvCertificates.Tests;

/// <summary>
/// Covers missing (404) certificates and failed loads of <see cref="AzureKvCertificatesConfigurationProvider"/>.
/// </summary>
public class AzureKvCertificatesLoadFailureTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static AzureKvCertificatesConfigurationProvider CreateProvider(Mock<CertificateClient> client, Mock<SecretClient> secretClient)
    {
        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = "secrets",
            AzureErrorReloadTimes = 0,
            AzureErrorReloadDelay = 0
        };
        return new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options);
    }

    private static Task NotFoundFor(string missing, string name)
    {
        if (name == missing)
        {
            throw new RequestFailedException(404, "Certificate not found");
        }
        return Task.CompletedTask;
    }

    [Fact]
    public void SkipsCertificateDeletedBetweenListingAndReading()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetClientMocks(client, secretClient, name => NotFoundFor("Certificate2", name),
            ("Certificate1", "Value1", true, BaseTime),
            ("Certificate2", "Value2", true, BaseTime));

        using var provider = CreateProvider(client, secretClient);
        provider.Load();

        Assert.Contains("Value1", provider.Get("secrets:Certificate1"));
        Assert.False(provider.TryGet("secrets:Certificate2", out _));
    }

    [Fact]
    public void SkipsCertificateWhoseSecretIsMissing()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetClientMocks(client, secretClient, null,
            ("Certificate1", "Value1", true, BaseTime),
            ("Certificate2", "Value2", true, BaseTime));
        var notFound = new RequestFailedException(404, "Secret not found");
        secretClient.Setup(c => c.GetSecretAsync("Certificate2", null, default)).ThrowsAsync(notFound);
        secretClient.Setup(c => c.GetSecretAsync("Certificate2", null, null, default)).ThrowsAsync(notFound);

        using var provider = CreateProvider(client, secretClient);
        provider.Load();

        Assert.Contains("Value1", provider.Get("secrets:Certificate1"));
        Assert.False(provider.TryGet("secrets:Certificate2", out _));
    }

    [Fact]
    public void RemovesPreviouslyLoadedCertificateDeletedBetweenListingAndReading()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetClientMocks(client, secretClient, null,
            ("Certificate1", "Value1", true, BaseTime),
            ("Certificate2", "Value2", true, BaseTime));

        using var provider = CreateProvider(client, secretClient);
        provider.Load();
        var token = provider.GetReloadToken();
        Assert.NotNull(provider.Get("secrets:Certificate2"));

        MockSetupUtils.SetClientMocks(client, secretClient, name => NotFoundFor("Certificate2", name),
            ("Certificate1", "Value1", true, BaseTime),
            ("Certificate2", "Value2", true, BaseTime.AddMinutes(1)));
        provider.Load();

        Assert.True(token.HasChanged);
        Assert.Contains("Value1", provider.Get("secrets:Certificate1"));
        Assert.False(provider.TryGet("secrets:Certificate2", out _));
    }

    [Fact]
    public void FailsLoadForErrorsOtherThanNotFound()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetClientMocks(client, secretClient, _ => throw new RequestFailedException(500, "Server error"),
            ("Certificate1", "Value1", true, BaseTime));

        using var provider = CreateProvider(client, secretClient);

        var ex = Assert.Throws<RequestFailedException>(() => provider.Load());
        Assert.Equal(500, ex.Status);
    }

    [Fact]
    public void FailedReloadKeepsPreviousDataAndRecoversOnNextLoad()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetClientMocks(client, secretClient, null, ("Certificate1", "Value1", true, BaseTime));

        using var provider = CreateProvider(client, secretClient);
        provider.Load();
        var token = provider.GetReloadToken();

        MockSetupUtils.SetClientMocks(client, secretClient, _ => throw new RequestFailedException(500, "Server error"),
            ("Certificate1", "Value2", true, BaseTime.AddMinutes(1)));
        Assert.Throws<RequestFailedException>(() => provider.Load());

        Assert.False(token.HasChanged);
        Assert.Contains("Value1", provider.Get("secrets:Certificate1"));

        MockSetupUtils.SetClientMocks(client, secretClient, null, ("Certificate1", "Value2", true, BaseTime.AddMinutes(1)));
        provider.Load();

        Assert.True(token.HasChanged);
        Assert.Contains("Value2", provider.Get("secrets:Certificate1"));
    }

    [Fact]
    public async Task LoaderFaultsOnNotFoundByDefault()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetClientMocks(client, secretClient, name => NotFoundFor("Certificate1", name),
            ("Certificate1", "Value1", true, BaseTime));

        using var loader = new ParallelCertificateLoader(client.Object, secretClient.Object);
        loader.AddCertificateToLoad("Certificate1");

        var ex = await Assert.ThrowsAsync<RequestFailedException>(() => loader.WaitForAllSecrets());
        Assert.Equal(404, ex.Status);
    }

    [Fact]
    public async Task LoaderReturnsNullEntryForNotFoundWhenSkippingIsEnabled()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetClientMocks(client, secretClient, name => NotFoundFor("Certificate1", name),
            ("Certificate1", "Value1", true, BaseTime),
            ("Certificate2", "Value2", true, BaseTime));

        using var loader = new ParallelCertificateLoader(client.Object, secretClient.Object, skipMissingCertificates: true);
        loader.AddCertificateToLoad("Certificate1");
        loader.AddCertificateToLoad("Certificate2");

        var results = await loader.WaitForAllSecrets();

        Assert.Equal(2, results.Length);
        Assert.Single(results, r => r.Item1 == null && r.Item2 == null);
        Assert.Equal("Certificate2", results.Single(r => r.Item2 != null).Item2.Name);
    }
}
