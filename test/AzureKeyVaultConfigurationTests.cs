//   \\      /\  /\\
//  o \\ \  //\\// \\
//  |  \//\//       \\
// Copyright (c) i-Wallsmedia 2025 Alex & Artem Paskhin All rights reserved.

// Licensed to the .NET Foundation under one or more agreements.
// See the LICENSE file in the project root for more information.

using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using DotNetCore.Azure.Configuration.KvCertificates.Tests.Helpers;
using Microsoft.Extensions.Primitives;
using Moq;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DotNetCore.Azure.Configuration.KvCertificates.Tests;

public partial class AzureKeyVaultConfigurationTests
{
    private static TimeSpan NoReloadDelay { get; } = TimeSpan.FromMilliseconds(20);


    [Fact]
    public void LoadsAllSecretsFromVaultIntoSection()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate1", "Value1", true, null),
                ("Certificate2", "Value2", true, null));

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = "secrets"
        };

        // Act
        using (var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options))
        {
            provider.Load();

            var childKeys = provider.GetChildKeys(Enumerable.Empty<string>(), null).ToArray();
            Assert.Equal(new[] { "secrets", "secrets" }, childKeys);
            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("secrets:Certificate1"));
            Assert.Equal("{\"Pkcs12Base64\":\"Value2\",\"PemCertBase64\":null}", provider.Get("secrets:Certificate2"));
        }
    }

    [Fact]
    public void LoadsAllSecretsFromVaultIntoEncodeSection()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();


        MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("secrets--Certificate1", "Value1", true, null),
                ("secrets--Certificate2", "Value2", true, null));


        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null
        };

        // Act
        using (var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options))
        {
            provider.Load();

            var childKeys = provider.GetChildKeys(Enumerable.Empty<string>(), null).ToArray();
            Assert.Equal(new[] { "secrets", "secrets" }, childKeys);
            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("secrets:Certificate1"));
            Assert.Equal("{\"Pkcs12Base64\":\"Value2\",\"PemCertBase64\":null}", provider.Get("secrets:Certificate2"));
        }
    }

    private KeyVaultCertificateWithPolicy CreateCertificate(string name, string value, bool? enabled = true, DateTimeOffset? updated = null)
    {
        var id = new Uri("http://azure.keyvault/" + name);

        var CertificateProperties = CertificateModelFactory.CertificateProperties(id, name: name, updatedOn: updated);
        CertificateProperties.Enabled = enabled;

        return CertificateModelFactory.KeyVaultCertificateWithPolicy(CertificateProperties);
    }

    [Fact]
    public void DoesNotLoadFilteredItems()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate1", "Value1", true, null),
                ("Certificate2", "Value2", true, null));

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultCertificates = new List<string> { "Certificate1" },
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null
        };

        // Act
        using (var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options))
        {
            provider.Load();

            // Assert
            var childKeys = provider.GetChildKeys(Enumerable.Empty<string>(), null).ToArray();
            Assert.Equal(new[] { "Certificate1" }, childKeys);
            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));
        }
    }

    [Fact]
    public void DoesNotLoadFilteredAndRemapItems()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate1", "Value1", true, null),
                ("Certificate2", "Value2", true, null));


        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultCertificateMap = new Dictionary<string, string> { ["Certificate1"] = "CertificateMap" },
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null

        };

        // Act
        using (var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options))
        {
            provider.Load();

            // Assert
            var childKeys = provider.GetChildKeys(Enumerable.Empty<string>(), null).ToArray();
            Assert.Equal(new[] { "CertificateMap" }, childKeys);
            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("CertificateMap"));
        }
    }

    [Fact]
    public void DoesNotLoadDisabledItems()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();


        MockSetupUtils.SetClientMocks(client,
            secretClient,
            null,
            ("Certificate1", "Value1", true, null),
            ("Certificate2", "Value2", false, null),
            ("Certificate3", "Value3", null, null));

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null
        };

        // Act
        using (var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options))
        {
            provider.Load();

            // Assert
            var childKeys = provider.GetChildKeys(Enumerable.Empty<string>(), null).ToArray();
            Assert.Equal(new[] { "Certificate1" }, childKeys);
            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));
            Assert.Throws<InvalidOperationException>(() => provider.Get("Certificate2"));
            Assert.Throws<InvalidOperationException>(() => provider.Get("Certificate3"));
        }
    }

    [Fact]
    public void SupportsReload()
    {
        var updated = DateTime.Now;

        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        MockSetupUtils.SetClientMocks(client,
            secretClient,
            null,
            ("Certificate1", "Value1", enabled: true, updated));

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null
        };

        // Act
        using (var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options))
        {
            provider.Load();

            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));

            MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate1", "Value2", enabled: true, updated: updated.AddSeconds(1)));

            provider.Load();
            Assert.Equal("{\"Pkcs12Base64\":\"Value2\",\"PemCertBase64\":null}", provider.Get("Certificate1"));
        }
    }

    [Fact]
    public async Task SupportsAutoReload()
    {
        var updated = DateTime.Now;
        int numOfTokensFired = 0;

        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        MockSetupUtils.SetClientMocks(client,
            secretClient,
            null,
            ("Certificate1", "Value1", enabled: true, updated));


        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null,
            ReloadInterval = NoReloadDelay
        };
        // Act & Assert
        using (var provider = new ReloadControlKeyVaultProvider(client.Object, secretClient.Object, options))
        {
            ChangeToken.OnChange(
                () => provider.GetReloadToken(),
                () =>
                {
                    numOfTokensFired++;
                });

            provider.Load();

            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));

            await provider.Wait();

            MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate1", "Value2", enabled: true, updated: updated.AddSeconds(1)));

            provider.Release();

            await provider.Wait();

            Assert.Equal("{\"Pkcs12Base64\":\"Value2\",\"PemCertBase64\":null}", provider.Get("Certificate1"));
            Assert.Equal(1, numOfTokensFired);
        }
    }

    [Fact]
    public async Task DoesntReloadUnchanged()
    {
        var updated = DateTime.Now;
        int numOfTokensFired = 0;

        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        MockSetupUtils.SetClientMocks(client,
            secretClient,
            null,
            ("Certificate1", "Value1", enabled: true, updated));

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null,
            ReloadInterval = NoReloadDelay
        };

        // Act
        using (var provider = new ReloadControlKeyVaultProvider(client.Object, secretClient.Object, options))
        {
            ChangeToken.OnChange(
                () => provider.GetReloadToken(),
                () =>
                {
                    numOfTokensFired++;
                });

            provider.Load();

            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));

            await provider.Wait();

            provider.Release();

            await provider.Wait();

            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));
            Assert.Equal(0, numOfTokensFired);
        }
    }

    [Fact]
    public async Task SupportsReloadOnRemove()
    {
        int numOfTokensFired = 0;

        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();


        MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate1", "Value1", true, null),
                ("Certificate2", "Value2", true, null));


        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null,
            ReloadInterval = NoReloadDelay
        };

        // Act
        using (var provider = new ReloadControlKeyVaultProvider(client.Object, secretClient.Object, options))
        {
            ChangeToken.OnChange(
                () => provider.GetReloadToken(),
                () =>
                {
                    numOfTokensFired++;
                });

            provider.Load();

            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));

            await provider.Wait();

            MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate2", "Value2", false, null));

            provider.Release();


            await provider.Wait();

            Assert.Throws<InvalidOperationException>(() => provider.Get("Certificate2"));
            Assert.Equal(1, numOfTokensFired);
        }
    }

    [Fact]
    public async Task SupportsReloadOnEnabledChange()
    {
        int numOfTokensFired = 0;

        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate1", "Value1", true, null),
                ("Certificate2", "Value2", true, null));


        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null,
            ReloadInterval = NoReloadDelay
        };

        // Act
        using (var provider = new ReloadControlKeyVaultProvider(client.Object, secretClient.Object, options))
        {
            ChangeToken.OnChange(
                () => provider.GetReloadToken(),
                () =>
                {
                    numOfTokensFired++;
                });

            provider.Load();

            Assert.Equal("{\"Pkcs12Base64\":\"Value2\",\"PemCertBase64\":null}", provider.Get("Certificate2"));

            await provider.Wait();

            MockSetupUtils.SetClientMocks(client,
                secretClient,
                null,
                ("Certificate1", "Value2", true, null),
                ("Certificate2", "Value2", false, null));

            provider.Release();

            await provider.Wait();

            Assert.Throws<InvalidOperationException>(() => provider.Get("Certificate2"));
            Assert.Equal(1, numOfTokensFired);
        }
    }

    [Fact]
    public async Task SupportsReloadOnAdd()
    {
        int numOfTokensFired = 0;

        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        MockSetupUtils.SetClientMocks(client,
            secretClient,
            null,
            ("Certificate1", "Value1", true, null));

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null,
            ReloadInterval = NoReloadDelay
        };

        // Act
        using (var provider = new ReloadControlKeyVaultProvider(client.Object, secretClient.Object, options))
        {
            ChangeToken.OnChange(
                () => provider.GetReloadToken(),
                () =>
                {
                    numOfTokensFired++;
                });

            provider.Load();

            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));

            await provider.Wait();

            MockSetupUtils.SetClientMocks(client,
                    secretClient,
                    null,
                    ("Certificate1", "Value1", true, null),
                    ("Certificate2", "Value2", true, null));

            provider.Release();

            await provider.Wait();

            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));
            Assert.Equal("{\"Pkcs12Base64\":\"Value2\",\"PemCertBase64\":null}", provider.Get("Certificate2"));
            Assert.Equal(1, numOfTokensFired);
        }
    }

    [Fact]
    public void ReplaceDoubleMinusInKeyName()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();


        MockSetupUtils.SetClientMocks(client,
            secretClient,
            null,
            ("Section--Certificate1", "Value1", true, null));

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null
        };

        // Act
        using (var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options))
        {
            provider.Load();

            // Assert
            Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Section:Certificate1"));
        }
    }

    [Fact]
    public async Task LoadsSecretsInParallel()
    {
        var tcs = new TaskCompletionSource<object>(TaskCreationOptions.RunContinuationsAsynchronously);
        var expectedCount = 2;
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();



        MockSetupUtils.SetClientMocks(client,
            secretClient,
            async (id) =>
            {
                if (Interlocked.Decrement(ref expectedCount) == 0)
                {
                    tcs.SetResult(null);
                }

                await tcs.Task.TimeoutAfter(TimeSpan.FromSeconds(10));
            },
            ("Certificate1", "Value1", true, null),
            ("Certificate2", "Value2", true, null));

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null
        };

        // Act
        var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options);

        provider.Load();

        await tcs.Task;

        // Assert
        Assert.Equal("{\"Pkcs12Base64\":\"Value1\",\"PemCertBase64\":null}", provider.Get("Certificate1"));
        Assert.Equal("{\"Pkcs12Base64\":\"Value2\",\"PemCertBase64\":null}", provider.Get("Certificate2"));
    }

    [Fact]
    public void LimitsMaxParallelism()
    {
        var expectedCount = 10;
        var currentParallel = 0;
        var maxParallel = 0;
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        // Create 10 pages of 10 secrets
        List<(string name, string rawdata, bool? enabled, DateTimeOffset? updated)> pages =
            Enumerable.Range(0, 10).Select<int, (string name, string rawdata, bool? enabled, DateTimeOffset? updated)>(a => ("Certificate" + a.ToString(), a.ToString(), true, null)).ToList();


        MockSetupUtils.SetClientMocks(client,
            secretClient,
            async (id) =>
            {
                var i = Interlocked.Increment(ref currentParallel);

                maxParallel = Math.Max(i, maxParallel);

                await Task.Delay(30);
                Interlocked.Decrement(ref currentParallel);
            },
            pages
        );

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null
        };

        // Act
        var provider = new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options);

        provider.Load();

        // Assert
        for (int i = 0; i < expectedCount; i++)
        {
            Assert.Equal($"{{\"Pkcs12Base64\":\"{i}\",\"PemCertBase64\":null}}", provider.Get("Certificate" + i));
        }

        Assert.True(maxParallel <= 32);
    }

    [Fact]
    public void ConstructorThrowsForNullManager()
    {
        Assert.Throws<ArgumentNullException>(() => new AzureKvCertificatesConfigurationProvider(null, null, null));
    }

    [Fact]
    public void ConstructorThrowsForNullValueOfClient()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();
        var options = new AzureKvCertificatesConfigurationOptions
        {
        };

        Assert.Throws<ArgumentNullException>(() => new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options));
    }

    [Fact]
    public void ConstructorThrowsForNullValueOfKeyVaultCertificateWithPolicyNameEncoder()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = new Uri("http://azure.com/keyvault/"),
            ConfigurationSectionPrefix = null,
            KeyVaultCertificateNameEncoder = null
        };

        Assert.Throws<ArgumentNullException>(() => new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options));
    }

    [Fact]
    public void ConstructorThrowsForNullValueOfUploadAndMapKeys()
    {
        var client = new Mock<CertificateClient>();
        var secretClient = new Mock<SecretClient>();

        var options = new AzureKvCertificatesConfigurationOptions
        {
            VaultUri = null,
            ConfigurationSectionPrefix = null,
            VaultCertificates = null
        };

        Assert.Throws<ArgumentNullException>(() => new AzureKvCertificatesConfigurationProvider(client.Object, secretClient.Object, options));
    }

}
