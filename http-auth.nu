use lib/curl.nu [detect-platform inspect-curl request]

def platform [] {
    let os = $nu.os-info.name
    let kernel = if $os == 'linux' { (sys host).kernel_version } else { '' }
    detect-platform $os $env $kernel
}

# Check local requirements only. This does not authenticate or contact a server.
export def check []: nothing -> record {
    inspect-curl $env.NU_HTTP_AUTH? (platform) $env
}

export def get [
    url: string
    --headers: record = {}
    --timeout: duration = 60sec
    --proxy: string
    --no-proxy: string
    --raw
    --ssl-revoke-best-effort
]: nothing -> any {
    request (check) GET $url {
        headers: $headers, timeout: $timeout, proxy: $proxy, no_proxy: $no_proxy
        raw: $raw, body: null, ssl_revoke_best_effort: $ssl_revoke_best_effort
    }
}

export def post [
    url: string
    --body: any
    --headers: record = {}
    --timeout: duration = 60sec
    --proxy: string
    --no-proxy: string
    --raw
    --ssl-revoke-best-effort
]: nothing -> any {
    request (check) POST $url {
        headers: $headers, timeout: $timeout, proxy: $proxy, no_proxy: $no_proxy
        raw: $raw, body: $body, ssl_revoke_best_effort: $ssl_revoke_best_effort
    }
}

export-env {
    # No startup output in scripts; interactive Nu stays usable if setup is missing.
    if $nu.is-interactive {
        let status = (inspect-curl $env.NU_HTTP_AUTH? (platform) $env)
        if not $status.ready {
            print --stderr $'http-auth: ($status.reason). Run `http-auth check` for details.'
        }
    }
}
