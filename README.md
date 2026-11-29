# nu-http-auth

A small standalone Nushell module for HTTP Negotiate/SPNEGO authentication.
The module delegates authentication to curl and returns native Nu values.
No Rust plugin, service, HSD/CC-specific logic or third-party Nu packages.

## First-version scope

| Platform | Default transport |
| --- | --- |
| Windows | `SystemRoot`/`WINDIR` + `System32/curl.exe`, otherwise `curl.exe` from PATH |
| WSL | Windows `curl.exe` from WSL's PATH |
| macOS / native Linux | Not supported yet |

Requires Nushell 0.117.0 or compatible and curl with **both SSPI and SPNEGO**.
WSL never silently substitutes native Linux curl. If Windows executables are
not exposed in PATH, configure the Windows executable explicitly.
The choice of transport is separated from request execution for future backends.
Only the `curl` backend is currently implemented.

## Load and use

From this checkout:

```nu
use ./http-auth.nu

http-auth check
http-auth get 'https://example.org/api'
http-auth post 'https://example.org/api' --body {name: example}
```

Import the module by name, not `use ... *`, so the built-in `get` is preserved.
For availability after starting Nu, put the same `use` with an absolute path in
your Nu configuration. This project does **not** install or edit startup files.
There is no integration with dotfiles, remote-ssh or release-nu.

Interactive import checks local requirements and warns on stderr if not ready.
Nu still starts normally. Scripts do not receive a startup banner; each request
checks the active configuration and fails clearly if it is not ready.
Checks run `curl --disable --version`, never an HTTP request or login attempt.

## Configuration

Settings are read from a native Nu record; set it before import for the startup
check, or change it later for subsequent requests:

```nu
# Windows
$env.NU_HTTP_AUTH = {
    backend: curl
    executable: 'C:\Tools\curl.exe'
}

# WSL, if Windows System32 is not in PATH
$env.NU_HTTP_AUTH = {
    backend: curl
    executable: '/mnt/c/Windows/System32/curl.exe'
}
```

Remove the override to restore platform defaults:

```nu
hide-env NU_HTTP_AUTH
```

`http-auth check` reports `platform`, `backend`, `executable`, `ready` and
`reason`. A ready transport is **not** proof of valid credentials or API access.
Explicit invalid choices never trigger fallback to another executable/backend.
On macOS/Linux even an explicit executable does not enable unsupported platforms.

## Requests

```nu
http-auth get $url --headers {APP: example} --timeout 30sec
http-auth post $url --body {eql: $query} --headers {APP: example}
http-auth get $url --proxy 'http://proxy.example:8080' --no-proxy 'internal.example'
```

- GET has no request body.
- POST serializes `--body` as JSON, with `Content-Type: application/json` unless
  overridden. Omitted/null body sends JSON `null`.
- Successful JSON is decoded to Nu values; other successful content returns text.
- `--raw` returns response text without JSON decoding.
- HTTP 204/205 return `null`, unless `--raw` is selected.
- Non-2xx responses fail; redirects are not followed automatically.
- Authentication, missing status, HTTP failure and process failure have distinct
  `HTTP_AUTH_*` errors. Error messages do not include response body/stderr.
- Timeout defaults to 60 seconds and must be positive.

TLS verification is enabled. For Windows Schannel environments that need it,
`--ssl-revoke-best-effort` is an explicit per-request option; it is not enabled
by default and does not turn TLS verification off.

## Credentials and limitations

Windows/WSL use the Windows context available to curl through SSPI. No passwords
or tokens are stored by the module. Import and checks never authenticate.
Do not place credentials in configuration or tracked files.

Network access, VPN, permissions, certificate trust and actual authentication
must be verified in the target environment. No live HSD/CC verification is
claimed. macOS/Linux Kerberos and other transport tools are future work.

## Offline tests

```sh
python3 -B -m unittest discover -s tests -v
```

Tests require Nu and Python, but no network or additional Python packages.
The process fixture simulates Windows curl on POSIX; run those cases in WSL,
macOS or Linux. On native Windows the POSIX fixture tests are skipped, while
platform/configuration/namespace tests still run. Actual Windows curl and SSPI
require a separate target-environment check.
