# The first backend. Platform selection is separate from HTTP execution so future
# backends need not change the public http-auth commands.

export def detect-platform [os: string, environment: record, kernel: string = '']: nothing -> string {
    match ($os | str lowercase) {
        'windows' => { 'windows' }
        'linux' => {
            let interop = ($environment.WSL_INTEROP? | default '')
            let distro = ($environment.WSL_DISTRO_NAME? | default '')
            if $interop != '' or $distro != '' or ($kernel | str lowercase | str contains 'microsoft') {
                'wsl'
            } else { 'linux' }
        }
        'macos' | 'darwin' => { 'macos' }
        _ => { 'unknown' }
    }
}

export def resolve-config [settings: any, platform: string, environment: record]: nothing -> record {
    let base = {platform: $platform, backend: 'curl', executable: null, ready: false, reason: 'invalid_configuration'}
    let config = if $settings == null { {} } else { $settings }
    if ($config | describe) !~ '^record' { return $base }
    if ($config | columns | any {|key| $key not-in [backend executable]}) { return $base }
    let backend = ($config.backend? | default 'curl')
    let executable = $config.executable?
    if (($backend | describe) != 'string' or
        ($executable != null and (($executable | describe) != 'string' or ($executable | str trim | is-empty)))) {
        return $base
    }
    if $backend != 'curl' { return ($base | upsert backend $backend | upsert reason 'unsupported_backend') }
    if $platform not-in [windows wsl] { return ($base | upsert reason 'unsupported_platform') }
    let candidate = if $executable != null { $executable } else if $platform == 'windows' {
        let system_root = ($environment.SystemRoot? | default $environment.SYSTEMROOT? | default $environment.WINDIR?)
        if ($system_root | describe) == 'string' and ($system_root | is-not-empty) {
            $system_root | path join 'System32' 'curl.exe'
        } else { 'curl.exe' }
    } else {
        # WSL exposes Windows executables through PATH. Never substitute Linux curl.
        'curl.exe'
    }
    $base | upsert executable $candidate | upsert reason 'unchecked'
}

export def inspect-curl [settings: any, platform: string, environment: record]: nothing -> record {
    let config = (resolve-config $settings $platform $environment)
    if $config.reason != 'unchecked' { return $config }
    let candidate = $config.executable
    let binary = if ($candidate | str contains '/') or ($candidate | str contains '\') {
        try { $candidate | path expand } catch { null }
    } else {
        let matches = (which $candidate | where type == 'external')
        $matches.0.path?
    }
    if $binary == null or ($binary | path type) != 'file' {
        return ($config | upsert reason 'missing_executable')
    }
    let found = ($config | upsert executable $binary)
    let probe = (try { ^$binary --disable --version | complete } catch { null })
    if $probe == null or $probe.exit_code != 0 {
        return ($found | upsert reason 'executable_unavailable')
    }
    let features = ($probe.stdout | lines | where {|line| $line =~ '(?i)^features:'}
        | str join ' ' | str lowercase | split row --regex '\s+')
    if 'sspi' not-in $features or 'spnego' not-in $features {
        return ($found | upsert reason 'missing_sspi_or_spnego')
    }
    $found | upsert ready true | upsert reason 'ready'
}

def fail [message: string] { error make {msg: $message} }

def header-arguments [headers: record, method: string] {
    mut arguments = []
    mut content_type = false
    for header in ($headers | transpose name value) {
        if (($header.value | describe) != 'string' or
            $header.name !~ "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$" or $header.value =~ '[\r\n]') {
            fail 'HTTP_AUTH_INVALID_HEADERS'
        }
        if ($header.name | str lowercase) == 'content-type' { $content_type = true }
        $arguments = ($arguments | append [--header $'($header.name): ($header.value)'])
    }
    if $method == 'POST' and not $content_type {
        $arguments = ($arguments | append [--header 'Content-Type: application/json'])
    }
    $arguments
}

# Internal entrypoint accepts an inspected transport explicitly, allowing offline
# tests on any host without a production "pretend Windows" environment switch.
export def request [transport: record, method: string, url: string, options: record]: nothing -> any {
    if not $transport.ready { fail $'HTTP_AUTH_NOT_READY: ($transport.reason)' }
    if $method not-in [GET POST] { fail 'HTTP_AUTH_UNSUPPORTED_METHOD' }
    if $url !~ '(?i)^https?://[^/\s]+' { fail 'HTTP_AUTH_INVALID_URL' }
    if ($options.timeout | describe) != 'duration' or $options.timeout <= 0sec {
        fail 'HTTP_AUTH_INVALID_TIMEOUT'
    }
    # JSON numeric formatting is locale-independent (unlike `into string`).
    let timeout = ($options.timeout / 1sec | to json -r)
    mut arguments = [--disable --silent --show-error --max-time $timeout --negotiate --user ':' --request $method]
    $arguments = ($arguments | append (header-arguments $options.headers $method))
    for option in [[--proxy $options.proxy] [--noproxy $options.no_proxy]] {
        if $option.1 != null {
            if ($option.1 | describe) != 'string' { fail 'HTTP_AUTH_INVALID_OPTIONS' }
            $arguments = ($arguments | append $option)
        }
    }
    if $options.ssl_revoke_best_effort {
        $arguments = ($arguments | append '--ssl-revoke-best-effort')
    }
    let body = if $method == 'POST' {
        let encoded = (try { {value: ($options.body | to json -r)} } catch { null })
        if $encoded == null { fail 'HTTP_AUTH_INVALID_BODY' }
        $encoded.value
    } else { null }
    let binary = $transport.executable
    let marker = "\n__NU_HTTP_AUTH_STATUS__:%{http_code}:%{http_connect}"
    let response = (try {
        if $body == null {
            ^$binary ...$arguments --write-out $marker $url | complete
        } else {
            $body | ^$binary ...$arguments --data-binary '@-' --write-out $marker $url | complete
        }
    } catch { null })
    # Raise outside catch to avoid leaking failed-process paths or response data.
    if $response == null { fail 'HTTP_AUTH_TRANSPORT_UNAVAILABLE' }
    if $response.exit_code in [67 94] { fail 'HTTP_AUTH_AUTHENTICATION_FAILED' }
    let parsed = ($response.stdout | parse --regex '(?s)^(?<body>.*)\r?\n__NU_HTTP_AUTH_STATUS__:(?<http>[0-9]{3}):(?<connect>[0-9]{3})\s*\z')
    if ($parsed | is-empty) { fail 'HTTP_AUTH_STATUS_UNAVAILABLE' }
    let result = ($parsed | first)
    if $result.http in ['401' '403' '407'] or $result.connect in ['401' '403' '407'] {
        fail 'HTTP_AUTH_AUTHENTICATION_FAILED'
    }
    if $result.http == '000' { fail 'HTTP_AUTH_STATUS_UNAVAILABLE' }
    if ($result.http | into int) not-in 200..299 { fail $'HTTP_AUTH_HTTP_ERROR: ($result.http)' }
    if $response.exit_code != 0 { fail $'HTTP_AUTH_REQUEST_FAILED: ($response.exit_code)' }
    if $options.raw { return $result.body }
    if $result.http in ['204' '205'] { return null }
    try { $result.body | from json } catch { $result.body }
}
