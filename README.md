# cpa-awsquick

Amazon Quick (AWS Quick) provider plugin for [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) v8.

`cpa-awsquick` is a single in-process dynamic library (`.so` / `.dll` / `.dylib`) that adds Amazon Quick as a provider. It handles OAuth sign-in, registers the `quick-*` model catalog, and streams Claude Messages requests over Amazon Quick's WebSocket transport. Requests in OpenAI, Responses and Gemini formats work too: the host translates them.

It is not a desktop client, a standalone proxy server or a web console. It never launches a local desktop app and never reads the system credential store.

## Install

Download the archive for your platform from [Releases](https://github.com/patch7337/cpa-awsquick/releases), then extract the library into CLIProxyAPI's plugin directory.

| Platform | Archive | Library |
|---|---|---|
| Linux amd64 | `cpa-awsquick_<version>_linux_amd64.zip` | `cpa-awsquick.so` |
| Linux arm64 | `cpa-awsquick_<version>_linux_arm64.zip` | `cpa-awsquick.so` |
| macOS Intel | `cpa-awsquick_<version>_darwin_amd64.zip` | `cpa-awsquick.dylib` |
| macOS Apple Silicon | `cpa-awsquick_<version>_darwin_arm64.zip` | `cpa-awsquick.dylib` |
| Windows amd64 | `cpa-awsquick_<version>_windows_amd64.zip` | `cpa-awsquick.dll` |
| Windows arm64 | `cpa-awsquick_<version>_windows_arm64.zip` | `cpa-awsquick.dll` |

Each archive holds exactly one file, the library, at its root. `checksums.txt` lists the SHA-256 of every archive. The plugin is also listed in the [CLIProxyAPI plugin store](https://github.com/router-for-me/CLIProxyAPI-Plugins-Store), so CLIProxyAPI's plugin manager can install and update it for you.

## Configure

The plugin is configured under `plugins.configs.cpa-awsquick` in CLIProxyAPI's `config.yaml`. The keys below are the ones you are most likely to set; the rest keep their defaults.

```yaml
plugins:
  cpa-awsquick:
    enabled: true
    priority: 0
    # social | enterprise | gateway | social_gateway
    oauth_provider: social
    # auto | direct_oidc | discovery
    oauth_mode: auto
```

| Key | Default | Purpose |
|---|---|---|
| `enabled` | `true` | Registers no capabilities when `false`. |
| `priority` | `0` | Plugin ordering inside the host. |
| `oauth_provider` | `social` | Which of the four Amazon Quick sign-in modes to use. |
| `oauth_mode` | `auto` | How the OAuth endpoints are resolved. |
| `region` | `""` | AWS region for the Quick tenant. |
| `proxy_url` | `""` | Upstream proxy for the WebSocket transport. |

## Sign in

Start the OAuth flow from CLIProxyAPI (its management API or web UI). The plugin runs the PKCE flow in-process, opens the callback on a local port, and stores the token in the host. Sign-in works in four modes: Social, Enterprise, Gateway and Social-Gateway. Pick the one with `oauth_provider`.

## Models

All models are registered with `owned_by: "awsquick"` and `type: "claude"`.

| Model | Role |
|---|---|
| `quick-balanced` | Default for general use. |
| `quick-smart` | Higher reasoning. |
| `quick-fast` | Fast responses, thinking off. |
| `quick-auto` | Amazon Quick picks the tier. |

A suffix such as `-think`, `-off`, `-low`, `-medium`, `-high` or `-max` overrides the thinking effort for a request.

## What it does with a request

- **Account scheduling.** Picks a healthy signed-in account for each request and keeps one request on one WebSocket channel.
- **Claude Messages passthrough.** Streams native events and strips Amazon Quick internal artifacts and account identifiers from the output.
- **Client tool bridging.** Routes tool calls that the client defines. `tool_bridge_mode` selects `xml` (default) or `native_outpost` (OAuth cloud modes only). The plugin never runs tools itself.
- **Quota and scheduler.** Reports per-account quota to the host and exposes scheduler settings.

Destructive account-level cleanup (`cloud_session_cleanup`, `task_lane_auto_cleanup`) and the experimental Task Lane (`task_lane_enabled`) are off by default.

## Build

Requires Go 1.26 or later and a C toolchain (`CGO_ENABLED=1`).

```sh
cd src
go build -buildmode=c-shared -o ../dist/cpa-awsquick.so ./cmd/plugin
```

Set `GOOS` / `GOARCH` (and `CC` when cross-compiling) for other targets. `scripts/package-release.sh` packages Unix and cross-compiled targets into flat archives and updates `checksums.txt`; `scripts/package-release.ps1` packages Windows targets (`-GoArch amd64` or `arm64`).

```sh
go vet ./... && go test -race -count=1 ./...   # from src/
```

## License

[MIT](LICENSE)
