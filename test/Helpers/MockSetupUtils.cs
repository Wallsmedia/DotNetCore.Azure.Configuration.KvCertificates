//   \\      /\  /\\
//  o \\ \  //\\// \\
//  |  \//\//       \\
// Copyright (c) i-Wallsmedia 2025 Alex & Artem Paskhin All rights reserved.

// Licensed to the .NET Foundation under one or more agreements.
// See the LICENSE file in the project root for more information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Azure;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using Moq;

namespace DotNetCore.Azure.Configuration.KvCertificates.Tests.Helpers;

public static class MockSetupUtils
{
    public static void SetClientMocks(
        Mock<CertificateClient> mockCrtClient,
        Mock<SecretClient> mockSecClient,
        Func<string, Task> getSecretCallback,
        params (string name, string rawdata, bool? enabled, DateTimeOffset? updated)[] pagesTestData)
    {
        SetClientMocks(mockCrtClient, mockSecClient, getSecretCallback, pagesTestData.ToList());
    }

    public static void SetClientMocks(
        Mock<CertificateClient> mockCrtClient,
        Mock<SecretClient> mockSecClient,
        Func<string, Task> getSecretCallback,
        List<(string name, string rawdata, bool? enabled, DateTimeOffset? updated)> pagesTestData)

    {

        mockCrtClient.Reset();
        mockSecClient.Reset();

        getSecretCallback ??= (_ => Task.CompletedTask);

        List<CertificateProperties> certificateProperties = new();
        List<KeyVaultSecret> keyVaultSecrets = new();
        List<KeyVaultCertificateWithPolicy> keyVaultCertificateWithPolicies = new();

        foreach (var (name, value, enabled, updated) in pagesTestData)
        {
            keyVaultCertificateWithPolicies.Add(CreateCertificate(name, enabled, updated));
            keyVaultSecrets.Add(CreateSecret(name, value, enabled, updated));
            certificateProperties.Add(CreateCertificateProperties(name, value, enabled, updated));
        }

        mockCrtClient.Setup(m => m.GetPropertiesOfCertificatesAsync(false, default))
            .Returns((bool name, CancellationToken token) =>
           new MockAsyncPageable<CertificateProperties>(certificateProperties));

        foreach (var certificateProp in certificateProperties)
        {

            mockCrtClient.Setup(client => client.GetPropertiesOfCertificateVersionsAsync(certificateProp.Name, default))
            .Returns((string name, CancellationToken token) =>
               new MockAsyncPageable<CertificateProperties>(certificateProperties));
        }


        foreach (var keyVaultSecret in keyVaultSecrets)
        {

            mockSecClient.Setup(client => client.GetSecretAsync(keyVaultSecret.Name, null, default))
           .Returns(async (string name, string version, CancellationToken token) =>
           {
               return Response.FromValue(keyVaultSecret, Mock.Of<Response>());
           });

            // SecretClient 4.12+ resolves GetSecretAsync(name) to the overload with the content type parameter.
            mockSecClient.Setup(client => client.GetSecretAsync(keyVaultSecret.Name, null, null, default))
           .Returns(async (string name, string version, SecretContentType? contentType, CancellationToken token) =>
           {
               return Response.FromValue(keyVaultSecret, Mock.Of<Response>());
           });
        }

        foreach (var keyVaultCertificateWithPolicy in keyVaultCertificateWithPolicies)
        {

            mockCrtClient.Setup(client => client.GetCertificateAsync(keyVaultCertificateWithPolicy.Name, default))
           .Returns(async (string name, CancellationToken token) =>
           {
               await getSecretCallback(name);
               return Response.FromValue(keyVaultCertificateWithPolicy, Mock.Of<Response>());
           });
        }

    }

    public static CertificateProperties CreateCertificateProperties(string name, string value, bool? enabled = true, DateTimeOffset? updated = null)
    {
        var id = new Uri("http://azure.com/keyvault/" + name);
        var certificateProperties = CertificateModelFactory.CertificateProperties(id, name: name, updatedOn: updated);
        certificateProperties.Enabled = enabled;
        return certificateProperties;

    }
    public static KeyVaultSecret CreateSecret(string name, string value, bool? enabled = true, DateTimeOffset? updated = null)
    {
        var id = new Uri("http://azure.com/keyvault/" + name);

        var secretProperties = SecretModelFactory.SecretProperties(id, name: name, updatedOn: updated);
        secretProperties.Enabled = enabled;

        return SecretModelFactory.KeyVaultSecret(secretProperties, value);
    }

    public static KeyVaultCertificateWithPolicy CreateCertificate(string name,
     bool? enabled = true,
     DateTimeOffset? updated = null)
    {
        var id = new Uri("http://azure.com/keyvault/" + name);

        var certificateProperties = CertificateModelFactory.CertificateProperties(
            id,
            name: name,
            updatedOn: updated,
            version: "0.1.0",
            x509thumbprint: new byte[] { 1, 2, 3, 34, 0 });

        updated = updated ?? DateTimeOffset.UtcNow;

        certificateProperties.Enabled = enabled;

        var certificatePolicy = new CertificatePolicy(WellKnownIssuerNames.Self, "CN=Azure SDK")
        {
            ReuseKey = true,
            CertificateTransparency = true,
            Exportable = false,
            ContentType = CertificateContentType.Pem,
            KeySize = 3072
        };

        return CertificateModelFactory.KeyVaultCertificateWithPolicy
            (certificateProperties,
            new Uri("http://azure.com/keyvault/" + name),
            new Uri("http://azure.com/keyvault/" + name),
            new byte[] { 1, 2, 3, 34, 0 },
            certificatePolicy);
    }

    /// <summary>
    /// Mocks a vault that holds a single enabled certificate whose secret carries real certificate material.
    /// </summary>
    /// <param name="secretValue">The secret value: base64 PFX for <see cref="CertificateContentType.Pkcs12"/>, PEM text for <see cref="CertificateContentType.Pem"/>.</param>
    /// <param name="cer">The DER encoded public certificate.</param>
    public static void SetCertificateMocks(
        Mock<CertificateClient> mockCrtClient,
        Mock<SecretClient> mockSecClient,
        string name,
        string secretValue,
        CertificateContentType contentType,
        byte[] cer)
    {
        mockCrtClient.Reset();
        mockSecClient.Reset();

        var updated = DateTimeOffset.UtcNow;
        var certificateId = new Uri($"https://test.vault.azure.net/certificates/{name}/v1");
        var secretId = new Uri($"https://test.vault.azure.net/secrets/{name}/v1");

        var certificateProperties = CertificateModelFactory.CertificateProperties(certificateId, name: name, updatedOn: updated, version: "v1");
        certificateProperties.Enabled = true;

        var policy = new CertificatePolicy(WellKnownIssuerNames.Self, "CN=Azure SDK") { ContentType = contentType };
        var certificate = CertificateModelFactory.KeyVaultCertificateWithPolicy(
            certificateProperties,
            new Uri($"https://test.vault.azure.net/keys/{name}/v1"),
            secretId,
            cer,
            policy);

        var secretProperties = SecretModelFactory.SecretProperties(secretId, name: name, updatedOn: updated);
        secretProperties.Enabled = true;
        secretProperties.ContentType = contentType.ToString();
        var secret = SecretModelFactory.KeyVaultSecret(secretProperties, secretValue);

        var propertiesList = new List<CertificateProperties> { certificateProperties };

        mockCrtClient.Setup(c => c.GetPropertiesOfCertificatesAsync(false, default))
            .Returns(() => new MockAsyncPageable<CertificateProperties>(propertiesList));
        mockCrtClient.Setup(c => c.GetPropertiesOfCertificateVersionsAsync(name, default))
            .Returns(() => new MockAsyncPageable<CertificateProperties>(propertiesList));
        mockCrtClient.Setup(c => c.GetCertificateAsync(name, default))
            .ReturnsAsync(() => Response.FromValue(certificate, Mock.Of<Response>()));

        mockSecClient.Setup(c => c.GetSecretAsync(name, null, default))
            .ReturnsAsync(() => Response.FromValue(secret, Mock.Of<Response>()));
        mockSecClient.Setup(c => c.GetSecretAsync(name, null, null, default))
            .ReturnsAsync(() => Response.FromValue(secret, Mock.Of<Response>()));
    }
}
