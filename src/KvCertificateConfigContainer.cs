//   \\      /\  /\\
//  o \\ \  //\\// \\
//  |  \//\//       \\
// Copyright (c) i-Wallsmedia 2021 Alex & Artem Paskhin All rights reserved.

// Licensed to the .NET Foundation under one or more agreements.
// See the LICENSE file in the project root for more information.

using Azure.Core;
using System;
using System.ComponentModel;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DotNetCore.Azure.Configuration.KvCertificates;

/// <summary>
/// Json based Key Vault certificate configuration container,
/// stored as a JSON string in the configuration value of the certificate.
/// </summary>
[TypeConverter(typeof(KvCertificateConfigContainerConverter))]
public class KvCertificateConfigContainer
{
    private readonly object _sync = new();
    private X509Certificate2 _x509Certificate2;
    private string _pkcs12Base64;
    private string _pemCertBase64;

    /// <summary>
    /// Gets the certificate with its private key materialized from <see cref="Pkcs12Base64"/> / <see cref="PemCertBase64"/>.
    /// The value is created once and cached; the instance is owned by this container and must not be disposed by the caller.
    /// Returns <c>null</c> when no certificate data is set or the data cannot be parsed.
    /// </summary>
    [JsonIgnore]
    public X509Certificate2 X509Certificate2
    {
        get
        {
            lock (_sync)
            {
                return _x509Certificate2 ??= CreateCertificate();
            }
        }
    }

    /// <summary>
    /// Base64 of the PKCS#12 (PFX) content, or the PEM text with the private key when <see cref="PemCertBase64"/> is set.
    /// </summary>
    public string Pkcs12Base64
    {
        get => _pkcs12Base64;
        set => Reset(ref _pkcs12Base64, value);
    }

    /// <summary>
    /// Base64 of the DER encoded public certificate (.cer). Set only for the PEM content type.
    /// </summary>
    public string PemCertBase64
    {
        get => _pemCertBase64;
        set => Reset(ref _pemCertBase64, value);
    }

    private void Reset(ref string field, string value)
    {
        lock (_sync)
        {
            field = value;
            _x509Certificate2?.Dispose();
            _x509Certificate2 = null;
        }
    }

    private X509Certificate2 CreateCertificate()
    {
        try
        {
            if (Pkcs12Base64 == null)
            {
                return null;
            }

            if (PemCertBase64 == null)
            {
                byte[] rawData = Convert.FromBase64String(Pkcs12Base64);
                return X509CertificateLoader.LoadPkcs12(rawData, null);
            }

            byte[] cer = Convert.FromBase64String(PemCertBase64);
            using var pemCertificate = PemReader.LoadCertificate(Pkcs12Base64.AsSpan(), cer, allowCertificateOnly: true);
            // PEM based certificates need to be re-imported from PFX to be usable by SSL on all platforms
            byte[] pkcs12 = pemCertificate.Export(X509ContentType.Pfx);
            return X509CertificateLoader.LoadPkcs12(pkcs12, null);
        }
        catch (Exception ex) when (ex is FormatException or System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            return null;
        }
    }
}

/// <summary>
/// Converts a JSON string into <see cref="KvCertificateConfigContainer"/> for configuration binding.
/// Returns <c>null</c> when the value is not valid JSON.
/// </summary>
public class KvCertificateConfigContainerConverter : TypeConverter
{
    public override bool CanConvertFrom(ITypeDescriptorContext context, Type sourceType)
    {
        return sourceType == typeof(string);
    }

    public override object ConvertFrom(ITypeDescriptorContext context, CultureInfo culture, object value)
    {
        if (value is not string str)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<KvCertificateConfigContainer>(str);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}



