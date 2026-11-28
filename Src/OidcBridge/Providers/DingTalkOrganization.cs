using Microsoft.AspNetCore.WebUtilities;
using System.Net.Mail;
using System.Text.Json;

namespace OidcBridge.Providers;

internal sealed class DingTalkOrganization(HttpClient client, string corpId, string? emailDomain, bool includeDirectoryEmail,
    DingTalkOrganization.EmailSource? defaultSource, IReadOnlyDictionary<string, DingTalkOrganization.EmailSource> clientSources,
    bool? assumeEmailVerified,
    IReadOnlyDictionary<(string ClientId, string Subject), string> verifiedDirectoryEmails)
{
    public string CorpId { get; } = corpId;

    internal static DingTalkOrganization? FromConfiguration(HttpClient client, IConfiguration? configuration)
    {
        var directory = configuration?.GetSection("DingTalkOrganization");
        if (directory is null || !directory.Exists())
        {
            return null;
        }

        var expectedCorpId = directory["CorpId"];
        var trustedDomain = directory["EmailDomain"];
        var source = ParseEmailSource(directory["EmailSource"]);
        var clientSources = ReadClientSources(directory.GetSection("ClientEmailSources"));
        var needsDomain = source != EmailSource.Directory || clientSources.ContainsValue(EmailSource.Enterprise);
        if (string.IsNullOrWhiteSpace(expectedCorpId) || needsDomain && string.IsNullOrWhiteSpace(trustedDomain) ||
            trustedDomain is not null && (Uri.CheckHostName(trustedDomain) != UriHostNameType.Dns || !trustedDomain.Contains('.')))
        {
            throw new InvalidOperationException("DingTalk organization mode requires CorpId and a valid EmailDomain when using org_email.");
        }

        var includeDirectoryEmail = directory.GetValue<bool>("IncludeDirectoryEmail");
        var assumeVerified = directory.GetValue<bool?>("AssumeEmailVerified");
        var directoryEmailEnabled = includeDirectoryEmail || source == EmailSource.Directory || clientSources.ContainsValue(EmailSource.Directory);
        var byIdentity = new Dictionary<(string ClientId, string Subject), string>();
        var addresses = new HashSet<(string ClientId, string Email)>();
        foreach (var entry in directory.GetSection("VerifiedDirectoryEmails").GetChildren())
        {
            var clientId = entry["ClientId"];
            var subject = entry["Subject"];
            var email = entry["Email"];
            if (!directoryEmailEnabled || string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(subject) ||
                !TryReadMailbox(email, out var mailbox) || !addresses.Add((clientId, mailbox.Address.ToUpperInvariant())) ||
                !byIdentity.TryAdd((clientId, subject), mailbox.Address))
            {
                throw new InvalidOperationException("DingTalk verified directory emails require enabled directory lookup, unique client and subject bindings, and one subject per address in each client.");
            }
        }

        return new DingTalkOrganization(client, expectedCorpId, trustedDomain, includeDirectoryEmail, source, clientSources,
            assumeVerified, byIdentity);
    }

    private static Dictionary<string, EmailSource> ReadClientSources(IConfigurationSection section)
    {
        var sources = new Dictionary<string, EmailSource>(StringComparer.Ordinal);
        if (section.Value is not null)
        {
            throw new InvalidOperationException("DingTalkOrganization:ClientEmailSources must be a list of client email sources.");
        }

        foreach (var entry in section.GetChildren())
        {
            var clientId = entry["ClientId"];
            if (string.IsNullOrWhiteSpace(clientId) || ParseEmailSource(entry["EmailSource"]) is not { } source ||
                !sources.TryAdd(clientId, source))
            {
                throw new InvalidOperationException("DingTalkOrganization:ClientEmailSources requires a unique ClientId and an EmailSource for each entry.");
            }
        }

        return sources;
    }

    private static EmailSource? ParseEmailSource(string? value) => value switch
    {
        null => null,
        "org_email" => EmailSource.Enterprise,
        "email" => EmailSource.Directory,
        _ => throw new InvalidOperationException("DingTalk EmailSource must be org_email or email.")
    };

    internal async Task<DirectoryEmail> ReadEmailAsync(TokenRequest exchange, string unionId, CancellationToken cancellationToken)
    {
        var application = await PostAsync("https://api.dingtalk.com/v1.0/oauth2/accessToken",
            new { appKey = exchange.ClientId, appSecret = exchange.ClientSecret }, cancellationToken);
        var accessToken = ReadString(application, "accessToken");
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            throw Reject("DingTalk did not issue an organization access token.");
        }

        var mapping = await PostAsync(DirectoryEndpoint("user/getbyunionid", accessToken), new { unionid = unionId }, cancellationToken);
        var userId = ReadString(Result(mapping, "member lookup"), "userid");
        if (string.IsNullOrWhiteSpace(userId))
        {
            throw Reject("DingTalk could not match the authorized account to an organization member.");
        }

        var response = await PostAsync(DirectoryEndpoint("v2/user/get", accessToken), new { userid = userId }, cancellationToken);
        var member = Result(response, "member details");
        if (ReadString(member, "userid") != userId || ReadString(member, "unionid") != unionId ||
            !member.TryGetProperty("active", out var active) || active.ValueKind != JsonValueKind.True)
        {
            throw Reject("DingTalk did not confirm an active member with the authorized identity.");
        }

        var source = clientSources.TryGetValue(exchange.ClientId, out var clientSource) ? clientSource : defaultSource;
        var organizationEmail = ReadString(member, "org_email");
        var directoryEmail = ReadString(member, "email");
        if (source != EmailSource.Directory && TryReadMailbox(organizationEmail, out var enterprise) &&
            StringComparer.OrdinalIgnoreCase.Equals(enterprise.Host, emailDomain))
        {
            var verified = assumeEmailVerified ?? (source is null);
            if (string.IsNullOrEmpty(directoryEmail) || StringComparer.Ordinal.Equals(directoryEmail, enterprise.Address))
            {
                verified = VerifiedFlagOrDefault(member, "email_verified", verified);
            }

            return new DirectoryEmail(enterprise.Address, VerifiedFlagOrDefault(member, "org_email_verified", verified));
        }
        if ((source == EmailSource.Directory || source is null && includeDirectoryEmail) &&
            TryReadMailbox(directoryEmail, out var directoryMailbox))
        {
            var verified = assumeEmailVerified is true || verifiedDirectoryEmails.TryGetValue((exchange.ClientId, unionId), out var address) &&
                StringComparer.Ordinal.Equals(directoryMailbox.Address, address);
            return new DirectoryEmail(directoryMailbox.Address, VerifiedFlagOrDefault(member, "email_verified", verified));
        }
        if (source == EmailSource.Directory)
        {
            throw Reject("DingTalk directory did not return a usable email for this member.");
        }
        if (string.IsNullOrWhiteSpace(organizationEmail))
        {
            throw Reject("DingTalk directory did not return an enterprise mailbox for this member.");
        }
        throw Reject("DingTalk enterprise mailbox does not match the configured email domain.");
    }

    private static bool VerifiedFlagOrDefault(JsonElement member, string field, bool fallback) =>
        member.TryGetProperty(field, out var verified) ? verified.ValueKind == JsonValueKind.True : fallback;

    private static bool TryReadMailbox(string? mailbox, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out MailAddress? result) =>
        MailAddress.TryCreate(mailbox, out result) && result.Address == mailbox;

    internal sealed record DirectoryEmail(string Address, bool Verified);

    internal enum EmailSource
    {
        Enterprise,
        Directory
    }

    private async Task<JsonElement> PostAsync(string url, object payload, CancellationToken cancellationToken)
    {
        using var response = await client.PostAsJsonAsync(url, payload, cancellationToken);
        if ((int)response.StatusCode >= 500 || (int)response.StatusCode == 429)
        {
            throw new HttpRequestException("DingTalk organization directory is unavailable.");
        }
        if (!response.IsSuccessStatusCode)
        {
            throw Reject($"DingTalk organization request returned HTTP {(int)response.StatusCode}.");
        }
        using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(cancellationToken), cancellationToken: cancellationToken);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw Reject("DingTalk organization returned an invalid response.");
        }
        return document.RootElement.Clone();
    }

    private static JsonElement Result(JsonElement response, string operation)
    {
        if (response.TryGetProperty("errcode", out var error) && error.ValueKind == JsonValueKind.Number && error.TryGetInt32(out var code))
        {
            if (code != 0)
            {
                throw Reject($"DingTalk organization {operation} returned error code {code}.");
            }
            if (response.TryGetProperty("result", out var result) && result.ValueKind == JsonValueKind.Object)
            {
                return result;
            }
        }
        throw Reject($"DingTalk organization {operation} returned an invalid response.");
    }

    private static string? ReadString(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string DirectoryEndpoint(string path, string accessToken) =>
        QueryHelpers.AddQueryString($"https://oapi.dingtalk.com/topapi/{path}", "access_token", accessToken);

    private static OAuthProviderException Reject(string message) => new("invalid_grant", message);
}
