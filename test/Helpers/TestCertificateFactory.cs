//   \\      /\  /\\
//  o \\ \  //\\// \\
//  |  \//\//       \\
// Copyright (c) i-Wallsmedia 2025 Alex & Artem Paskhin All rights reserved.

// Licensed to the .NET Foundation under one or more agreements.
// See the LICENSE file in the project root for more information.

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DotNetCore.Azure.Configuration.KvCertificates.Tests.Helpers;

/// <summary>
/// Creates throw-away certificates so the tests do not depend on a real Key Vault.
/// </summary>
internal static class TestCertificateFactory
{
    public static X509Certificate2 CreateSelfSigned()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=KvCertificates.Tests", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        // Reload so the private key is exportable independently of the disposed RSA instance.
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    /// <summary>The secret value Key Vault returns for a PKCS#12 certificate.</summary>
    public static string ToPfxBase64(X509Certificate2 certificate)
    {
        return Convert.ToBase64String(certificate.Export(X509ContentType.Pfx));
    }

    /// <summary>The secret value Key Vault returns for a PEM certificate: the private key followed by the certificate.</summary>
    public static string ToPem(X509Certificate2 certificate)
    {
        using var rsa = certificate.GetRSAPrivateKey();
        return rsa.ExportPkcs8PrivateKeyPem() + "\n" + certificate.ExportCertificatePem();
    }
}
