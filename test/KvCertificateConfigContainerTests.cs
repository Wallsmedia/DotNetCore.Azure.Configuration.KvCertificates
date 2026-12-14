//   \\      /\  /\\
//  o \\ \  //\\// \\
//  |  \//\//       \\
// Copyright (c) i-Wallsmedia 2025 Alex & Artem Paskhin All rights reserved.

// Licensed to the .NET Foundation under one or more agreements.
// See the LICENSE file in the project root for more information.

using DotNetCore.Azure.Configuration.KvCertificates.Tests.Helpers;
using System;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace DotNetCore.Azure.Configuration.KvCertificates.Tests;

public class KvCertificateConfigContainerTests
{
    private static readonly KvCertificateConfigContainerConverter Converter = new();

    [Fact]
    public void ReturnsNullWhenNoDataIsSet()
    {
        Assert.Null(new KvCertificateConfigContainer().X509Certificate2);
    }

    [Theory]
    [InlineData("not base64 !!!")]
    [InlineData("AAECAwQ=")]
    public void ReturnsNullForInvalidData(string pkcs12Base64)
    {
        var container = new KvCertificateConfigContainer { Pkcs12Base64 = pkcs12Base64 };

        Assert.Null(container.X509Certificate2);
    }

    [Fact]
    public void ReturnsSameInstanceForConcurrentReads()
    {
        using var certificate = TestCertificateFactory.CreateSelfSigned();
        var container = new KvCertificateConfigContainer { Pkcs12Base64 = TestCertificateFactory.ToPfxBase64(certificate) };
        var results = new X509Certificate2[32];

        Parallel.For(0, results.Length, i => results[i] = container.X509Certificate2);

        Assert.NotNull(results[0]);
        Assert.All(results, r => Assert.Same(results[0], r));
    }

    [Fact]
    public void ChangingDataInvalidatesCachedCertificate()
    {
        using var first = TestCertificateFactory.CreateSelfSigned();
        using var second = TestCertificateFactory.CreateSelfSigned();
        var container = new KvCertificateConfigContainer { Pkcs12Base64 = TestCertificateFactory.ToPfxBase64(first) };
        Assert.Equal(first.Thumbprint, container.X509Certificate2.Thumbprint);

        container.Pkcs12Base64 = TestCertificateFactory.ToPfxBase64(second);

        Assert.Equal(second.Thumbprint, container.X509Certificate2.Thumbprint);
    }

    [Fact]
    public void LoadsPemCertificate()
    {
        using var certificate = TestCertificateFactory.CreateSelfSigned();
        var container = new KvCertificateConfigContainer
        {
            Pkcs12Base64 = TestCertificateFactory.ToPem(certificate),
            PemCertBase64 = Convert.ToBase64String(certificate.RawData)
        };

        Assert.Equal(certificate.Thumbprint, container.X509Certificate2?.Thumbprint);
        Assert.True(container.X509Certificate2.HasPrivateKey);
    }

    [Fact]
    public void SerializesOnlyTheRawData()
    {
        using var certificate = TestCertificateFactory.CreateSelfSigned();
        var container = new KvCertificateConfigContainer { Pkcs12Base64 = TestCertificateFactory.ToPfxBase64(certificate) };
        Assert.NotNull(container.X509Certificate2);

        var json = JsonSerializer.Serialize(container);

        Assert.DoesNotContain(nameof(KvCertificateConfigContainer.X509Certificate2), json);
        Assert.Equal(container.Pkcs12Base64, JsonSerializer.Deserialize<KvCertificateConfigContainer>(json).Pkcs12Base64);
    }

    [Fact]
    public void ConverterReadsJson()
    {
        var result = Converter.ConvertFrom(null, null, "{\"Pkcs12Base64\":\"abc\",\"PemCertBase64\":null}");

        var container = Assert.IsType<KvCertificateConfigContainer>(result);
        Assert.Equal("abc", container.Pkcs12Base64);
    }

    [Theory]
    [InlineData("{ not json")]
    [InlineData("")]
    public void ConverterReturnsNullForInvalidJson(string value)
    {
        Assert.Null(Converter.ConvertFrom(null, null, value));
    }

    [Fact]
    public void ConverterReturnsNullForNonStringValue()
    {
        Assert.Null(Converter.ConvertFrom(null, null, 42));
    }
}
