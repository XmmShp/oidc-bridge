# OIDC Bridge

[简体中文](../zh-CN/README.md) · [Project README](../../README.md) · [Development standards](../../.standards/docs/en/README.md)

OIDC Bridge exposes a standard OpenID Connect authorization-code interface for supported OAuth providers. The [project README](../../README.md) covers provider setup, client registration, and local development.

## RSA signing key

Supply one unencrypted RSA private key of at least 2048 bits in PKCS#8 (`PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`) PEM format. Both settings are strings and default to empty. Set `SigningKeyPath` to an absolute path or a path relative to the content root, or set `SigningKey` to the complete PEM with line breaks. Mount the file read-only or inject the inline PEM through your secret store. Share the same key across replicas and restart the service after changing it.

For a fresh installation, create the key in a directory accessible only to the deployment owner. The repository ignores `.secrets/`.

```bash
umask 077
mkdir -p .secrets
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out .secrets/oidc-signing.pem
export SigningKeyPath="$(pwd)/.secrets/oidc-signing.pem"
```

For an upgrade from a release that derives RSA from a master secret, export its existing private key once in a trusted environment using the source and dependencies of the deployed release. In that release, call `SigningKeyDerivation.Derive(previousSecret)` with the exact previous value and save `ExportPkcs8PrivateKeyPem()` to a protected file. Supply that file as `SigningKeyPath` and remove the old `SigningKey` value before starting the new release. Compare the `kid` and RSA public parameters in JWKS before and after upgrading. Reusing the same RSA key preserves JWKS and allows existing, unexpired tickets and tokens to continue working. Generating a new RSA key changes the JWKS key ID and invalidates previously issued bridge tickets and wrapped access tokens. Coordinate a key change across replicas and allow downstream JWKS caches to refresh.

## TLS and mTLS

OIDC Bridge can terminate TLS directly in Kestrel. The existing HTTP listener remains available for local development or deployments where a reverse proxy terminates TLS. `BaseUrl` sets the public issuer and callback URLs. It is independent of the listener address, so use the externally reachable HTTPS URL in production.

### Direct HTTPS

Add the following to the existing configuration. An explicit `Kestrel:Endpoints` listener takes precedence over `ASPNETCORE_URLS`, including the container's default HTTP listener.

```json
{
  "BaseUrl": "https://auth.example.com",
  "Kestrel": {
    "Endpoints": {
      "Https": {
        "Url": "https://0.0.0.0:8443",
        "Certificate": {
          "Path": "/tls/server.pfx"
        }
      }
    }
  }
}
```

Set the PFX password through `Kestrel__Endpoints__Https__Certificate__Password` if required. For PEM, set `Certificate:Path` to the certificate chain file with the server certificate first, and set `Certificate:KeyPath` to the private key file. Set `Password` if the PEM key is encrypted. Paths can be absolute or relative to the content root. The PFX, private key, and any password are secrets. Mount certificate files read-only and supply passwords from your deployment's secret store. See [Kestrel endpoint configuration](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel/endpoints?view=aspnetcore-10.0).

### Require client certificates

Set `Kestrel:Endpoints:Https:ClientCertificateMode` to `RequireCertificate`. This requires a valid client certificate during the TLS handshake for every route on that listener, including discovery, authorization, and callbacks. The default `NoCertificate` provides server-only TLS.

| Setting | Type and default | Behavior |
| --- | --- | --- |
| `Kestrel:ClientCertificateTrust:RootPath` | Optional path, unset by default | Loads a PEM root CA certificate at startup. Only chains anchored at this CA are accepted. When omitted, Kestrel uses the operating system's trust store. Clients should send any required intermediate certificates. |
| `Kestrel:ClientCertificateTrust:CheckRevocation` | Optional boolean, `false` | Set to `true` to check client certificate revocation online. Issue certificates with reachable revocation information before enabling it. |

These trust settings apply to listeners that request client certificates. A relative CA path resolves against the content root. The public CA certificate contains no private key. Restart the bridge after replacing the client CA or changing its revocation policy. Kestrel settings use the [configuration precedence in the project README](../../README.md#configuration). Environment variables use `__` between key segments.

Run the following with the TLS files and RSA signing key mounted read-only. Supply the PFX password through the host environment. To serve regular HTTPS, omit the client certificate mode and CA settings.

```bash
docker run -d --name oidc-bridge -p 443:8443 \
  --mount type=bind,source="$(pwd)/tls",target=/tls,readonly \
  --mount type=bind,source="$(pwd)/.secrets",target=/run/secrets,readonly \
  -e BaseUrl=https://auth.example.com \
  -e SigningKeyPath=/run/secrets/oidc-signing.pem \
  -e Kestrel__Endpoints__Https__Url=https://0.0.0.0:8443 \
  -e Kestrel__Endpoints__Https__Certificate__Path=/tls/server.pfx \
  -e Kestrel__Endpoints__Https__Certificate__Password \
  -e Kestrel__Endpoints__Https__ClientCertificateMode=RequireCertificate \
  -e Kestrel__ClientCertificateTrust__RootPath=/tls/client-ca.pem \
  ghcr.io/xmmshp/oidc-bridge:latest
```

Verify discovery from a client that trusts the server CA. The same request without a client certificate should fail at the handshake when using `RequireCertificate`.

```bash
curl --cert client.pem --key client.key \
  https://auth.example.com/dingtalk/.well-known/openid-configuration
```

For public browser sign-in, a reverse proxy can serve regular HTTPS to browsers and present its own client certificate over mTLS to the bridge. If the bridge listener is the security boundary, expose its mTLS port only to authorized peers and leave plaintext or server-only listeners off. Client certificates authenticate the TLS peer. OIDC token requests still use the registered platform credentials and existing OIDC validation.

## OpenTelemetry

Set `OTEL_EXPORTER_OTLP_ENDPOINT` to enable export for all three signals. It is unset by default. The example sends OTLP over HTTP/protobuf using the Collector's default HTTP receiver port.

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
export OTEL_SERVICE_NAME=oidc-bridge
```

Containers accept the same variables through `-e` or the deployment environment. `OTEL_SERVICE_NAME` defaults to `oidc-bridge`. Use `grpc` with a gRPC receiver (typically port 4317). Supply any exporter authentication through `OTEL_EXPORTER_OTLP_HEADERS` from your secret store. Standard per-signal `OTEL_EXPORTER_OTLP_*` overrides apply once the common endpoint is set. See the [OpenTelemetry .NET OTLP exporter](https://github.com/open-telemetry/opentelemetry-dotnet/tree/main/src/OpenTelemetry.Exporter.OpenTelemetryProtocol#configuring-signals-when-using-useotlpexporter).

| Signal | What the bridge exports |
| --- | --- |
| Logs | Structured token rejections, upstream failures, and client configuration reload results. Request-scoped records carry trace and span IDs. |
| Metrics | ASP.NET Core request duration and .NET runtime metrics. `oidc_bridge.token.requests` counts token results by provider and outcome. `oidc_bridge.upstream.duration` measures upstream code exchange and profile retrieval in seconds by provider, operation, and outcome. |
| Traces | ASP.NET Core server spans named by route template and child spans for upstream code exchange and profile retrieval. Inbound W3C trace context correlates requests with the calling service. Browser redirects start separate requests. |

Exported diagnostics omit raw request paths and query strings, OAuth credentials, codes, tokens, cookies, user profiles, and upstream response bodies. Trace context and baggage stay within the bridge's telemetry and are never forwarded to the upstream OAuth platforms.

## DingTalk organization email

Set `DingTalkOrganization:CorpId` for a DingTalk internal application. The bridge sends this value as `corpId` along with the `openid corpid` scope so DingTalk can select the configured organization during authorization. Give the application permission to read the consenting user's profile and organization directory details. At token exchange, the bridge verifies the organization returned by DingTalk and matches the consenting account to an active directory member. Both email sources come from the [DingTalk directory user details API](https://open.dingtalk.com/document/development/query-user-details).

```json
{
  "DingTalkOrganization": {
    "CorpId": "your-organization-id",
    "EmailSource": "org_email",
    "EmailDomain": "example.com",
    "AssumeEmailVerified": false,
    "ClientEmailSources": [
      { "ClientId": "your-dingtalk-app-id", "EmailSource": "email" }
    ]
  }
}
```

- `EmailSource` accepts `org_email` for the enterprise mailbox or `email` for the ordinary directory email. `ClientEmailSources` is an optional list of overrides by application ID. `EmailDomain` is required when an application uses `org_email`. With an explicit source, a missing or invalid mailbox rejects the exchange instead of selecting the other field.
- The optional boolean `AssumeEmailVerified` applies only when the upstream response omits the verification flag for the selected address. Set it to `true` only if your organization verifies mailbox ownership. A new explicit source defaults to `false`. An upstream boolean takes precedence. Null and malformed flags do not establish verification. `org_email_verified` applies to `org_email`. A generic `email_verified` applies to the enterprise address only when `email` is absent or contains the same address.
- `VerifiedDirectoryEmails` can record independently verified `email` bindings using the DingTalk application `ClientId`, member `Subject` (union ID), and exact `Email`. An upstream `false` still takes precedence. Keep bindings in restricted configuration and update them if mailbox ownership changes.
- With the OIDC `email` scope, the ID token includes standard `email` and `email_verified: true` for a verified address. An address without verification is available as `dingtalk_directory_email`. Organization directory email is available at token exchange, when the bridge has the application's credentials.

For existing organization configurations with no explicit source, the bridge still prefers `org_email` in the enterprise domain. `IncludeDirectoryEmail: true` allows fallback to `email` in that mode. When the verification option is omitted, the legacy mode continues trusting an enterprise mailbox in the configured domain if the upstream response omits the applicable flag. Set `AssumeEmailVerified: false` to require upstream verification for that mailbox.
