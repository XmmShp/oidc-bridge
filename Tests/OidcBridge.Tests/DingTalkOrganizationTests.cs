using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using OidcBridge.Providers;
using System.Text.Json;
using static OidcBridge.Tests.ProviderFixture;

namespace OidcBridge.Tests;

public sealed class DingTalkOrganizationTests
{
    [Theory]
    [InlineData("other-org")]
    [InlineData(null)]
    public async Task AuthorizationRequiresTheConfiguredOrganization(string? corpId)
    {
        using var fixture = new ProviderFixture("dingtalk", _ => Task.FromResult(Json(JsonSerializer.Serialize(
            new { accessToken = "user-token", expireIn = 3600, corpId }))), Organization());
        var authorization = new Uri(fixture.Provider.BuildAuthorizationUrl(Authorization()));
        var query = QueryHelpers.ParseQuery(authorization.Query);
        Assert.Equal("openid corpid", query["scope"]);
        Assert.Contains("corpId", query.Keys);
        Assert.Equal("test-org", query["corpId"]);
        var failure = await Assert.ThrowsAsync<OAuthProviderException>(() => fixture.Provider.ExchangeAuthorizationCodeAsync(Token(), default));
        Assert.Equal("invalid_grant", failure.Error);
    }

    [Theory]
    [InlineData("member@enterprise.example", "member-subject", true, false, true, true)]
    [InlineData("member@elsewhere.example", "member-subject", true, false, false, false)]
    [InlineData("member@enterprise.example", "other-subject", true, true, false, false)]
    [InlineData("member@enterprise.example", "member-subject", false, true, false, false)]
    [InlineData(null, "member-subject", true, false, false, false)]
    [InlineData(null, "member-subject", true, true, true, false)]
    [InlineData("member@elsewhere.example", "member-subject", true, true, true, false)]
    [InlineData("member@enterprise.example", "member-subject", true, true, true, true)]
    public async Task OnlyTheCurrentActiveMemberReceivesDirectoryClaims(
        string? mailbox, string unionId, bool active, bool includeDirectoryEmail, bool allowed, bool verified)
    {
        using var fixture = DirectoryFixture(Organization(includeDirectoryEmail), mailbox, unionId, active);

        var token = await fixture.Provider.ExchangeAuthorizationCodeAsync(Token(), default);
        if (!allowed)
        {
            await Assert.ThrowsAsync<OAuthProviderException>(() => fixture.Provider.GetAuthorizationProfileAsync(token, Token(), default));
            return;
        }

        var profile = JsonSerializer.SerializeToElement(await fixture.Provider.GetAuthorizationProfileAsync(token, Token(), default));
        Assert.Equal(verified ? mailbox : null, profile.GetProperty("email").GetString());
        Assert.Equal(verified ? JsonValueKind.True : JsonValueKind.Null, profile.GetProperty("email_verified").ValueKind);
        Assert.Equal(verified ? null : "personal@example.net", profile.GetProperty("dingtalk_directory_email").GetString());
        var userInfo = JsonSerializer.SerializeToElement(await fixture.Provider.GetUserInfoAsync(token.AccessToken, default));
        Assert.Equal(JsonValueKind.Null, userInfo.GetProperty("email").ValueKind);
        Assert.Equal(JsonValueKind.Null, userInfo.GetProperty("dingtalk_directory_email").ValueKind);
    }

    [Theory]
    [InlineData("client-id", "member-subject", "personal@example.net", true)]
    [InlineData("another-client", "member-subject", "personal@example.net", false)]
    [InlineData("client-id", "another-subject", "personal@example.net", false)]
    [InlineData("client-id", "member-subject", "changed@example.net", false)]
    public async Task VerifiedDirectoryAddressMustStillMatchTheClientSubjectAndAddress(
        string clientId, string subject, string email, bool verified)
    {
        var request = Token() with { ClientId = "client-id" };
        var configuration = Organization(includeDirectoryEmail: true, (clientId, subject, email));
        using var fixture = DirectoryFixture(configuration, null, "member-subject", true);
        var token = await fixture.Provider.ExchangeAuthorizationCodeAsync(request, default);
        var profile = JsonSerializer.SerializeToElement(await fixture.Provider.GetAuthorizationProfileAsync(token, request, default));
        Assert.Equal(verified ? "personal@example.net" : null, profile.GetProperty("email").GetString());
        Assert.Equal(verified ? JsonValueKind.True : JsonValueKind.Null, profile.GetProperty("email_verified").ValueKind);
        Assert.Equal(verified ? null : "personal@example.net", profile.GetProperty("dingtalk_directory_email").GetString());
        var userInfo = JsonSerializer.SerializeToElement(await fixture.Provider.GetUserInfoAsync(token.AccessToken, default));
        Assert.Equal(JsonValueKind.Null, userInfo.GetProperty("email").ValueKind);
        Assert.Equal(JsonValueKind.Null, userInfo.GetProperty("email_verified").ValueKind);
    }

    [Theory]
    [InlineData(false, "other-subject", "different@example.net")]
    [InlineData(true, "other-subject", "PERSONAL@example.net")]
    [InlineData(true, "member-subject", "different@example.net")]
    [InlineData(true, "other-subject", "Missing mailbox")]
    public void InvalidOrAmbiguousVerificationConfigurationFailsStartup(bool includeDirectoryEmail, string subject, string email)
    {
        var configuration = Organization(includeDirectoryEmail,
            ("client-id", "member-subject", "personal@example.net"), ("client-id", subject, email));
        using var client = new HttpClient();
        Assert.Throws<InvalidOperationException>(() => new DingTalkOAuthProvider(client, configuration));
    }

    [Theory]
    [InlineData("org_email", "member@enterprise.example")]
    [InlineData("email", "personal@example.net")]
    public async Task ConfiguredEmailSourceSelectsExactlyOneField(string source, string expectedAddress)
    {
        var configuration = Organization();
        configuration["DingTalkOrganization:EmailSource"] = source;
        configuration["DingTalkOrganization:AssumeEmailVerified"] = "true";
        if (source == "email")
        {
            configuration["DingTalkOrganization:EmailDomain"] = null;
        }

        using var fixture = DirectoryFixture(configuration, "member@enterprise.example", "member-subject", true);
        var profile = await ReadProfileAsync(fixture, Token());

        Assert.Equal(expectedAddress, profile.GetProperty("email").GetString());
        Assert.True(profile.GetProperty("email_verified").GetBoolean());
    }

    [Theory]
    [InlineData("org_email", null, "personal@example.net")]
    [InlineData("email", "member@enterprise.example", null)]
    public async Task MissingSelectedEmailDoesNotFallBackToTheOtherField(string source, string? organizationEmail, string? directoryEmail)
    {
        var configuration = Organization(includeDirectoryEmail: true);
        configuration["DingTalkOrganization:EmailSource"] = source;
        configuration["DingTalkOrganization:AssumeEmailVerified"] = "true";
        using var fixture = DirectoryFixture(configuration, organizationEmail, "member-subject", true, directoryEmail);

        var failure = await Assert.ThrowsAsync<OAuthProviderException>(() => ReadProfileAsync(fixture, Token()));

        Assert.Equal("invalid_grant", failure.Error);
    }

    [Theory]
    [InlineData("email", true, null, null, true)]
    [InlineData("email", false, null, null, false)]
    [InlineData("email", true, "false", null, false)]
    [InlineData("email", false, "true", null, true)]
    [InlineData("email", true, "\"true\"", null, false)]
    [InlineData("email", true, "null", null, false)]
    [InlineData("org_email", true, null, null, true)]
    [InlineData("org_email", false, null, null, false)]
    [InlineData("org_email", true, null, "false", false)]
    [InlineData("org_email", false, null, "true", true)]
    [InlineData("org_email", false, "true", null, false)]
    public async Task EmailVerificationUsesTheUpstreamFlagBeforeTheConfiguredAssumption(
        string source, bool assumeVerified, string? directoryVerification, string? organizationVerification, bool verified)
    {
        var configuration = Organization();
        configuration["DingTalkOrganization:EmailSource"] = source;
        configuration["DingTalkOrganization:AssumeEmailVerified"] = assumeVerified.ToString();
        using var fixture = DirectoryFixture(configuration, "member@enterprise.example", "member-subject", true,
            directoryVerification: directoryVerification, organizationVerification: organizationVerification);
        var profile = await ReadProfileAsync(fixture, Token());

        var address = source == "email" ? "personal@example.net" : "member@enterprise.example";
        Assert.Equal(verified ? address : null, profile.GetProperty("email").GetString());
        Assert.Equal(verified ? JsonValueKind.True : JsonValueKind.Null, profile.GetProperty("email_verified").ValueKind);
        Assert.Equal(verified ? null : address, profile.GetProperty("dingtalk_directory_email").GetString());
    }

    [Fact]
    public async Task ClientEmailSourceOverridesTheOrganizationDefaultOnlyForThatClient()
    {
        var configuration = Organization();
        configuration["DingTalkOrganization:EmailSource"] = "org_email";
        configuration["DingTalkOrganization:AssumeEmailVerified"] = "true";
        configuration["DingTalkOrganization:ClientEmailSources:0:ClientId"] = "directory-client";
        configuration["DingTalkOrganization:ClientEmailSources:0:EmailSource"] = "email";
        using var fixture = DirectoryFixture(configuration, "member@enterprise.example", "member-subject", true);

        var overridden = await ReadProfileAsync(fixture, Token() with { ClientId = "directory-client" });
        var standard = await ReadProfileAsync(fixture, Token());

        Assert.Equal("personal@example.net", overridden.GetProperty("email").GetString());
        Assert.Equal("member@enterprise.example", standard.GetProperty("email").GetString());
    }

    [Fact]
    public async Task UpstreamFalseTakesPrecedenceOverARecordedDirectoryBinding()
    {
        var configuration = Organization(false, ("app", "member-subject", "personal@example.net"));
        configuration["DingTalkOrganization:EmailSource"] = "email";
        using var fixture = DirectoryFixture(configuration, null, "member-subject", true, directoryVerification: "false");

        var profile = await ReadProfileAsync(fixture, Token());

        Assert.Equal(JsonValueKind.Null, profile.GetProperty("email_verified").ValueKind);
        Assert.Equal("personal@example.net", profile.GetProperty("dingtalk_directory_email").GetString());
    }

    [Theory]
    [InlineData("DingTalkOrganization:EmailSource", "loginEmail")]
    [InlineData("DingTalkOrganization:AssumeEmailVerified", "unknown")]
    [InlineData("DingTalkOrganization:ClientEmailSources:0:EmailSource", "email")]
    public void InvalidSourceOrVerificationConfigurationIsRejected(string key, string value)
    {
        var configuration = Organization();
        configuration[key] = value;
        using var client = new HttpClient();

        Assert.Throws<InvalidOperationException>(() => new DingTalkOAuthProvider(client, configuration));
    }

    private static async Task<JsonElement> ReadProfileAsync(ProviderFixture fixture, TokenRequest request)
    {
        var token = await fixture.Provider.ExchangeAuthorizationCodeAsync(request, default);
        return JsonSerializer.SerializeToElement(await fixture.Provider.GetAuthorizationProfileAsync(token, request, default));
    }

    private static ProviderFixture DirectoryFixture(IConfiguration configuration, string? mailbox, string unionId, bool active,
        string? directoryEmail = "personal@example.net", string? directoryVerification = null, string? organizationVerification = null) =>
        new("dingtalk", request =>
        {
            var member = new Dictionary<string, object?>
            {
                ["userid"] = "member-id",
                ["unionid"] = unionId,
                ["active"] = active,
                ["org_email"] = mailbox,
                ["email"] = directoryEmail
            };
            if (directoryVerification is not null)
            {
                member["email_verified"] = JsonSerializer.Deserialize<JsonElement>(directoryVerification);
            }
            if (organizationVerification is not null)
            {
                member["org_email_verified"] = JsonSerializer.Deserialize<JsonElement>(organizationVerification);
            }

            var response = request.RequestUri!.AbsolutePath switch
            {
                "/v1.0/oauth2/userAccessToken" => """{"accessToken":"user-token","expireIn":3600,"corpId":"test-org"}""",
                "/v1.0/contact/users/me" => """{"unionId":"member-subject","email":"profile@example.net"}""",
                "/v1.0/oauth2/accessToken" => """{"accessToken":"app-token"}""",
                "/topapi/user/getbyunionid" => """{"errcode":0,"result":{"userid":"member-id"}}""",
                "/topapi/v2/user/get" => JsonSerializer.Serialize(new { errcode = 0, result = member }),
                _ => throw new InvalidOperationException("Unexpected provider request.")
            };
            return Task.FromResult(Json(response));
        }, configuration);

    private static IConfiguration Organization(bool includeDirectoryEmail = false,
        params (string ClientId, string Subject, string Email)[] verifiedEmails)
    {
        var settings = new Dictionary<string, string?>
        {
            ["DingTalkOrganization:CorpId"] = "test-org",
            ["DingTalkOrganization:EmailDomain"] = "enterprise.example",
            ["DingTalkOrganization:IncludeDirectoryEmail"] = includeDirectoryEmail.ToString()
        };
        for (var i = 0; i < verifiedEmails.Length; i++)
        {
            var entry = verifiedEmails[i];
            var prefix = $"DingTalkOrganization:VerifiedDirectoryEmails:{i}";
            settings[$"{prefix}:ClientId"] = entry.ClientId;
            settings[$"{prefix}:Subject"] = entry.Subject;
            settings[$"{prefix}:Email"] = entry.Email;
        }
        return new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
    }
}
