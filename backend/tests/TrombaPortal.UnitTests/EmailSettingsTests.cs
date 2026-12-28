using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class EmailSettingsTests
{
    [Theory]
    [InlineData(EmailState.Off, "")]
    // The chart always sets the port and the security.
    [InlineData(EmailState.Off, "Host=;Port=587;Security=StartTls;From=;UserName=")]
    [InlineData(EmailState.Ready, "Host=smtp.example.com;From=portal@example.com")]
    [InlineData(EmailState.Ready, "Host=smtp.example.com;From=portal@example.com;UserName=u;Password=p;Security=Tls;Port=465")]
    [InlineData(EmailState.Invalid, "Host=smtp.example.com")]
    [InlineData(EmailState.Invalid, "Host=smtp.example.com;From=nobody")]
    [InlineData(EmailState.Invalid, "Host=smtp.example.com;From=portal@example.com;Port=0")]
    [InlineData(EmailState.Invalid, "Host=smtp.example.com;From=portal@example.com;Port=smtp")]
    [InlineData(EmailState.Invalid, "Host=smtp.example.com;From=portal@example.com;Security=Auto")]
    [InlineData(EmailState.Invalid, "Host=smtp.example.com;From=portal@example.com;UserName=u")]
    [InlineData(EmailState.Invalid, "Host=smtp.example.com;From=portal@example.com;Password=p")]
    [InlineData(EmailState.Invalid, "Host=smtp.example.com;From=portal@example.com;Security=None")]
    [InlineData(EmailState.Ready, "Host=127.0.0.1;From=portal@example.com;Security=None")]
    [InlineData(EmailState.Ready, "Host=localhost;From=portal@example.com;Security=None")]
    [InlineData(EmailState.Invalid, "Host=127.0.0.1;From=portal@example.com;Security=None;UserName=u;Password=p")]
    // The test mail server of Docker Compose, and only that name.
    [InlineData(EmailState.Ready, "Host=mailpit;Port=1025;From=portal@example.com;Security=None")]
    [InlineData(EmailState.Invalid, "Host=mailpit;From=portal@example.com;Security=None;UserName=u;Password=p")]
    [InlineData(EmailState.Invalid, "Host=mailpit.example.com;From=portal@example.com;Security=None")]
    [InlineData(EmailState.Invalid, "Host=smtp;From=portal@example.com;Security=None")]
    public void Settings_AreOffReadyOrInvalid(EmailState expected, string settings) =>
        Assert.Equal(expected, Read(settings, "Development").State);

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("mailpit")]
    public void InProduction_AConnectionWithoutEncryptionIsAlwaysInvalid(string host) =>
        Assert.Equal(EmailState.Invalid, Read($"Host={host};From=portal@example.com;Security=None", "Production").State);

    [Theory]
    [InlineData(" Security@Example.com ", "security@example.com")]
    [InlineData("first.last+cra@mail.example.co.uk", "first.last+cra@mail.example.co.uk")]
    [InlineData(null, null)]
    [InlineData("", null)]
    [InlineData("nobody", null)]
    [InlineData("a@b", null)]
    [InlineData("a@example.com,b@example.com", null)]
    [InlineData("a@example.com;b@example.com", null)]
    [InlineData("a@example.com b@example.com", null)]
    [InlineData("a@example.com\r\nBcc: b@example.com", null)]
    [InlineData("Name <a@example.com>", null)]
    [InlineData("a@b@example.com", null)]
    [InlineData("jörg@example.com", null)]
    public void OnlyOnePlainAddressIsAccepted(string? address, string? expected) =>
        Assert.Equal(expected, EmailSettings.NormalizeAddress(address));

    private static EmailSettings Read(string settings, string environment) => EmailSettings.Read(
        new ConfigurationBuilder().AddInMemoryCollection(settings.Split(';', StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Split('=', 2)).Select(s => KeyValuePair.Create("Email:" + s[0], (string?)s[1]))).Build(),
        new FakeEnvironment { EnvironmentName = environment });

    private sealed class FakeEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "";
        public string ApplicationName { get; set; } = "";
        public string ContentRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
