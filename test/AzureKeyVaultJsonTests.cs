//   \\      /\  /\\
//  o \\ \  //\\// \\
//  |  \//\//       \\
// Copyright (c) i-Wallsmedia 2025 Alex & Artem Paskhin All rights reserved.

// Licensed to the .NET Foundation under one or more agreements.
// See the LICENSE file in the project root for more information.

using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using DotNetCore.Azure.Configuration.KvCertificates.Tests.Helpers;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using Moq;
using System;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using Xunit;

// The mocks are set up for the default cancellation token, so the calls must not pass the test one.
#pragma warning disable xUnit1051

namespace DotNetCore.Azure.Configuration.KvCertificates.Tests;

/// <summary>
/// Runs the certificate flows against mocked Key Vault clients, so no network or Azure login is needed.
/// </summary>
public class AzureKeyVaultJsonTests
{
    private const string VaultUrl = "https://test.vault.azure.net/";
    private const string NamePfx = "test-jwt-pfx";
    private const string NamePem = "test-jwt-pem";

    [Fact]
    public void CertificateProviderJwtSmokeTestPfx()
    {
        // Arrange
        using var certificate = TestCertificateFactory.CreateSelfSigned();
        using var configuration = BuildConfiguration(NamePfx, TestCertificateFactory.ToPfxBase64(certificate), CertificateContentType.Pkcs12, certificate.RawData);

        // Act
        var section = AzureKvCertificatesConfigurationOptions.DefaultConfigurationSectionPrefix + ":" + NamePfx;
        var crt = configuration[section];
        var container = configuration.GetSection(section).Get<KvCertificateConfigContainer>();

        // Assert
        Assert.NotNull(crt);
        Assert.NotNull(container);
        Assert.Equal(certificate.Thumbprint, container.X509Certificate2?.Thumbprint);
        AssertCanSignAndEncrypt(container.X509Certificate2);
    }

    [Fact]
    public void CertificateProviderJwtSmokeTestPem()
    {
        // Arrange
        using var certificate = TestCertificateFactory.CreateSelfSigned();
        using var configuration = BuildConfiguration(NamePem, TestCertificateFactory.ToPem(certificate), CertificateContentType.Pem, certificate.RawData);

        // Act
        var section = AzureKvCertificatesConfigurationOptions.DefaultConfigurationSectionPrefix + ":" + NamePem;
        var crt = configuration[section];
        var container = configuration.GetSection(section).Get<KvCertificateConfigContainer>();

        // Assert
        Assert.NotNull(crt);
        Assert.NotNull(container);
        Assert.Equal(certificate.Thumbprint, container.X509Certificate2?.Thumbprint);
        AssertCanSignAndEncrypt(container.X509Certificate2);
    }

    [Fact]
    public async Task CertificateJwtSingVerificationSmokeTestPfx()
    {
        // Arrange
        using var certificate = TestCertificateFactory.CreateSelfSigned();
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetCertificateMocks(client, secretClient, NamePfx, TestCertificateFactory.ToPfxBase64(certificate), CertificateContentType.Pkcs12, certificate.RawData);

        // Act
        KeyVaultCertificateWithPolicy keyVaultCertificate = (await client.Object.GetCertificateAsync(NamePfx)).Value;
        var certName = keyVaultCertificate.Id.LocalPath.Split("/", StringSplitOptions.RemoveEmptyEntries)[1];

        KeyVaultSecret secret = (await secretClient.Object.GetSecretAsync(certName)).Value;
        string value = secret.Value;

        if (string.IsNullOrEmpty(value))
        {
            throw new InvalidDataException($"Secret {keyVaultCertificate.SecretId} contains no value");
        }

        Assert.True(secret.Properties.ContentType is null || secret.Properties.ContentType == CertificateContentType.Pkcs12);
        using var x509Cert = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(value), null);

        // Assert
        Assert.Equal(certificate.Thumbprint, x509Cert.Thumbprint);
        AssertCanSignAndEncrypt(x509Cert);
    }

    private static ConfigurationRoot BuildConfiguration(string name, string secretValue, CertificateContentType contentType, byte[] cer)
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        MockSetupUtils.SetCertificateMocks(client, secretClient, name, secretValue, contentType, cer);

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri(VaultUrl),
            VaultCertificates = { name }
        };

        var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options);
        return (ConfigurationRoot)new ConfigurationBuilder().Add(new ProviderSource(provider)).Build();
    }

    private static void AssertCanSignAndEncrypt(X509Certificate2 x509Cert)
    {
        Assert.NotNull(x509Cert);

        var token = CreateTestJwtTokenWithX509SigningCredentials(x509Cert);
        var (principal, _) = ValidateTokenWithX509SecurityToken(x509Cert, token);
        Assert.NotNull(principal);

        using RSA rsaPublic = x509Cert.GetRSAPublicKey();
        using RSA rsaPrivate = x509Cert.GetRSAPrivateKey();

        string textToBeEncrypted = "Hello World";
        byte[] encryptedBytes = rsaPublic.Encrypt(Encoding.UTF8.GetBytes(textToBeEncrypted), RSAEncryptionPadding.OaepSHA256);
        byte[] decryptedBytes = rsaPrivate.Decrypt(encryptedBytes, RSAEncryptionPadding.OaepSHA256);

        Assert.Equal(textToBeEncrypted, Encoding.UTF8.GetString(decryptedBytes));
    }

    private sealed class ProviderSource : IConfigurationSource
    {
        private readonly IConfigurationProvider _provider;

        public ProviderSource(IConfigurationProvider provider)
        {
            _provider = provider;
        }

        public IConfigurationProvider Build(IConfigurationBuilder builder)
        {
            return _provider;
        }
    }

    static string CreateTestJwtTokenWithX509SigningCredentials(X509Certificate2 signingCert)
    {
        var now = DateTime.UtcNow;
        var tokenHandler = new JwtSecurityTokenHandler();
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            IssuedAt = now,
            Expires = now + TimeSpan.FromDays(1),
            Issuer = "TestJwtSmoke",
            Audience = "Audience-TestJwtSmoke",
            Subject = new ClaimsIdentity(new Claim[]
                    {
                        new Claim(ClaimTypes.Name, "RootMan"),
                        new Claim(ClaimTypes.Role, "Sales"),
                        new Claim(ClaimTypes.Role, "Admin"),
                    }),
            SigningCredentials = new X509SigningCredentials(signingCert)
        };

        JwtSecurityToken token = tokenHandler.CreateJwtSecurityToken(tokenDescriptor);
        string tokenString = tokenHandler.WriteToken(token);
        return tokenString;
    }

    public static (ClaimsPrincipal, JwtSecurityToken) ValidateTokenWithX509SecurityToken(X509Certificate2 signingCert, string token)
    {
        JwtSecurityTokenHandler tokenHandler = new JwtSecurityTokenHandler();
        var key = new X509SecurityKey(signingCert);

        var validationParameters = new TokenValidationParameters()
        {

            ValidateAudience = false,
            ValidateIssuer = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = key
        };

        try
        {
            var claimsPrincipal = tokenHandler.ValidateToken(token, validationParameters, out var validatedToken);
            if (claimsPrincipal != null && validatedToken != null)
            {
                return (claimsPrincipal, validatedToken as JwtSecurityToken);
            }
        }
        catch { }

        return (null, null);
    }
}
