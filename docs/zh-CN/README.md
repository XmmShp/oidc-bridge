# OIDC Bridge

[English](../en/README.md) · [项目 README](../../README.md) · [开发规范](../../.standards/docs/zh-CN/README.md)

OIDC Bridge 将支持的 OAuth 平台接入标准 OpenID Connect 授权码流程。[项目 README](../../README.md) 介绍了平台配置、客户端注册和本地开发方式。

## RSA 签名密钥

请提供一份至少 2048 位的未加密 RSA 私钥，支持 PKCS#8 (`PRIVATE KEY`) 和 PKCS#1 (`RSA PRIVATE KEY`) PEM 格式。两个设置都是字符串，默认为空。可通过 `SigningKeyPath` 指定绝对路径或相对于内容根目录的路径，也可通过 `SigningKey` 提供带换行的完整 PEM。请只读挂载私钥文件，或通过密钥管理系统注入 PEM。所有副本使用同一份私钥，变更后需重启。

全新安装时，在只有部署者可以访问的目录中生成私钥。仓库已忽略 `.secrets/`。

```bash
umask 077
mkdir -p .secrets
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out .secrets/oidc-signing.pem
export SigningKeyPath="$(pwd)/.secrets/oidc-signing.pem"
```

从使用主密钥派生 RSA 的版本升级时，可在可信环境中使用当前部署版本的源码和依赖导出原私钥。将原配置的完整值传给旧版 `SigningKeyDerivation.Derive(previousSecret)`，再将 `ExportPkcs8PrivateKeyPem()` 的结果写入受保护的文件。启动新版前，将 `SigningKeyPath` 指向该文件并移除旧的 `SigningKey`。核对升级前后 JWKS 的 `kid` 和 RSA 公钥参数。复用原 RSA 私钥可保持 JWKS 一致，未过期的票据和令牌也可以继续使用。生成新 RSA 密钥会改变 JWKS 的 `kid`，并使已签发的 Bridge 票据和封装访问令牌失效。请协调所有副本同步换钥，并给下游留出刷新 JWKS 缓存的时间。

## TLS 与 mTLS

OIDC Bridge 可以直接在 Kestrel 终止 TLS。本地开发或由反向代理终止 TLS 时，仍可使用原有 HTTP 监听方式。`BaseUrl` 用于生成公开的 issuer 和回调 URL，与监听地址独立。生产环境应填写外部可访问的 HTTPS URL。

### 直接提供 HTTPS

将以下内容加入现有配置。显式配置的 `Kestrel:Endpoints` 优先于 `ASPNETCORE_URLS`，包括容器默认使用的 HTTP 监听地址。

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

PFX 需要密码时，通过 `Kestrel__Endpoints__Https__Certificate__Password` 提供。使用 PEM 时，将 `Certificate:Path` 指向证书链文件，并把服务端证书放在首位。将 `Certificate:KeyPath` 指向私钥文件，私钥已加密时再配置 `Password`。路径可以是绝对路径，也可以相对于内容根目录。PFX、私钥和密码均为密钥材料。请只读挂载证书文件，并通过部署环境的密钥管理系统注入密码。参阅 [Kestrel 端点配置](https://learn.microsoft.com/zh-cn/aspnet/core/fundamentals/servers/kestrel/endpoints?view=aspnetcore-10.0)。

### 要求客户端证书

将 `Kestrel:Endpoints:Https:ClientCertificateMode` 设为 `RequireCertificate`。该监听端口的所有路由都会在 TLS 握手时要求有效的客户端证书，包括发现、授权和回调。默认值 `NoCertificate` 提供单向 TLS。

| 配置 | 类型与默认值 | 作用 |
| --- | --- | --- |
| `Kestrel:ClientCertificateTrust:RootPath` | 可选路径，默认未设置 | 启动时加载 PEM 格式的根 CA 证书，仅接收能链接到该 CA 的客户端证书。省略时，Kestrel 使用操作系统信任库。客户端应发送所需的中间证书。 |
| `Kestrel:ClientCertificateTrust:CheckRevocation` | 可选布尔值，默认 `false` | 设为 `true` 后在线检查客户端证书是否已吊销。启用前应确保所签发证书的吊销信息可访问。 |

上述信任设置适用于请求客户端证书的监听端点。CA 的相对路径基于内容根目录。公开的 CA 证书不含私钥。替换客户端 CA 或修改吊销检查配置后需重启服务。Kestrel 设置遵循[项目 README 中的配置优先级](../../README.md#configuration)。环境变量用 `__` 分隔配置层级。

以下命令以只读方式挂载 TLS 文件和 RSA 签名私钥。从宿主机环境传入 PFX 密码。若使用单向 HTTPS，去掉客户端证书模式和 CA 配置即可。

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

在已信任服务端 CA 的客户端上验证 OIDC 发现端点。启用 `RequireCertificate` 后，同一请求若未提供客户端证书，应在握手阶段失败。

```bash
curl --cert client.pem --key client.key \
  https://auth.example.com/dingtalk/.well-known/openid-configuration
```

面向公开浏览器登录时，反向代理可以对浏览器提供单向 HTTPS，再携带自己的客户端证书通过 mTLS 连接 Bridge。若由 Bridge 监听端点执行访问控制，请仅向授权对端开放 mTLS 端口，并关闭明文或单向 TLS 监听。客户端证书验证的是 TLS 对端，OIDC 令牌请求仍需提供已注册的平台凭据并通过原有 OIDC 校验。

## OpenTelemetry

设置 `OTEL_EXPORTER_OTLP_ENDPOINT` 即可导出日志、指标和链路。该变量默认未设置。以下示例使用 Collector 默认的 HTTP 接收端口，通过 HTTP/protobuf 发送 OTLP 数据。

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
export OTEL_SERVICE_NAME=oidc-bridge
```

容器可通过 `-e` 或部署环境传入相同变量。`OTEL_SERVICE_NAME` 默认是 `oidc-bridge`。如果使用 gRPC 接收端（通常是 4317 端口），请将协议设为 `grpc`。导出器需要鉴权时，通过密钥管理系统注入 `OTEL_EXPORTER_OTLP_HEADERS`。设置通用端点后，也可以用标准的 `OTEL_EXPORTER_OTLP_*` 变量分别覆盖各信号的导出配置。参阅 [OpenTelemetry .NET OTLP 导出器文档](https://github.com/open-telemetry/opentelemetry-dotnet/tree/main/src/OpenTelemetry.Exporter.OpenTelemetryProtocol#configuring-signals-when-using-useotlpexporter)。

| 信号 | 导出内容 |
| --- | --- |
| 日志 | 结构化记录令牌请求拒绝、上游调用失败和客户端配置重载结果。请求内的日志可通过 trace ID 和 span ID 定位对应链路。 |
| 指标 | ASP.NET Core 请求耗时和 .NET 运行时指标。`oidc_bridge.token.requests` 按平台和结果统计令牌请求。`oidc_bridge.upstream.duration` 按平台、操作和结果记录上游授权码兑换与资料查询耗时，单位为秒。 |
| 链路 | ASP.NET Core 服务端 span 使用路由模板命名。上游授权码兑换和资料查询各有子 span。入站 W3C 链路上下文可关联调用方，浏览器重定向会发起独立请求。 |

导出的遥测数据会排除原始请求路径和查询参数、OAuth 凭据、授权码、令牌、Cookie、用户资料及上游响应正文。Bridge 不会向上游 OAuth 平台转发链路上下文或 baggage。

## 钉钉组织邮箱

为钉钉内部应用配置 `DingTalkOrganization:CorpId`。Bridge 将它作为 `corpId` 参数与 `openid corpid` 授权范围一同发送，让钉钉在授权时直接指定该组织。授予应用读取授权用户资料和组织通讯录成员详情的权限。兑换令牌时，Bridge 核验钉钉返回的组织，并将授权账号匹配到该组织的活跃成员。两个邮箱字段都来自[钉钉通讯录用户详情接口](https://open.dingtalk.com/document/development/query-user-details)。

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

- `EmailSource` 可设为 `org_email`（企业邮箱）或 `email`（普通通讯录邮箱）。`ClientEmailSources` 可按应用 ID 覆盖默认来源。应用使用 `org_email` 时必须填写 `EmailDomain`。显式指定来源后，所选地址缺失或无效会导致兑换令牌失败。
- 可选布尔值 `AssumeEmailVerified` 仅在上游未返回所选地址的验证标记时生效。请仅在组织已核实邮箱归属时启用。对显式指定的来源，此项默认为 `false`。上游返回的布尔值优先，空值和格式无效的标记都不能据此确认邮箱。`org_email_verified` 对应 `org_email`，通用的 `email_verified` 仅在 `email` 缺失或与企业邮箱是同一个地址时适用于企业邮箱。
- 可在 `VerifiedDirectoryEmails` 中用钉钉应用 `ClientId`、成员 `Subject`（union ID）和准确的 `Email` 记录独立核验过的普通通讯录邮箱。上游明确返回的 `false` 优先。请限制配置访问权限，并在邮箱归属变化时更新绑定。
- 请求 OIDC `email` scope 时，已核验地址会以标准 `email` 和 `email_verified: true` 写入 ID Token。未经核验的地址通过 `dingtalk_directory_email` 声明返回。组织通讯录邮箱在令牌兑换阶段读取，该阶段可使用应用凭据。

旧配置未指定任何邮箱来源时，Bridge 继续优先使用符合企业域名的 `org_email`。设置 `IncludeDirectoryEmail: true` 可在此模式下回退到 `email`。若未设置验证开关且上游缺少对应标记，旧模式继续信任符合企业域名的企业邮箱。把 `AssumeEmailVerified` 设为 `false` 后，该邮箱需由上游明确标记为已验证。
