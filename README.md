# mws
Mini-Webserver (mws) - small webserver for static web pages with reverse proxy
support written in go

## Intro
This webserver serves static web pages via http and/or https. Additional it
can act as reverse proxy.
If no certificates are specified, temporary ones will be created on the fly for the local hostname and localhost.

The server listens by default only on port 80. If only https should be provided,
this can be disabled with an empty `--http=""` option.

## Usage
```
  mws [flags]
```

### Flags
  * `-c`, `--config string` configuration file in yaml format (default "/etc/mws/mws.yaml")
  * `-d`, `--dir string`    directory to read files from (default ".")
  * `-h`, `--help`          help for mws
  * `-q`, `--quiet`         don't print connection messages 
  * `--http string`         address to listen on for http (default ":80")
  * `--https string`        address to listen on for https
  * `--timeout-read int`    timeout in seconds for http read (default 5)
  * `--timeout-write int`   timeout in seconds for http write (default 300)
  * `--tls-cert string`     path to the certificate file for https
  * `--tls-key string`      path to the key file for https
  * `-v`, `--version`       version for mws

**Note:** The default write timeout of 300 seconds (5 minutes) is set to accommodate serving large files such as EFI binaries for UEFI HTTP boot over slow networks. If you're only serving small static files, you can reduce this timeout for better security.

### Configuration File

The configuration file is in YAML format. By default `/etc/mws/mws.yaml` is
read if it exists; another file can be given with `--config`. Options set in
the configuration file override the corresponding command line flags. Options
which are not set, or set to an empty value, keep the command line or
default value.

| Option         | Flag              | Description |
|----------------|-------------------|-------------|
| `httpdir`      | `--dir`           | directory to read files from (default ".") |
| `http`         | `--http`          | address to listen on for http (default ":80") |
| `https`        | `--https`         | address to listen on for https (default: disabled) |
| `tlskey`       | `--tls-key`       | path to the key file for https |
| `tlscert`      | `--tls-cert`      | path to the certificate file for https |
| `readtimeout`  | `--timeout-read`  | timeout in seconds for http read (default 5, max 3600) |
| `writetimeout` | `--timeout-write` | timeout in seconds for http write (default 300, max 3600) |
| `quiet`        | `--quiet`         | don't print connection messages (default false) |
| `revproxy`     |                   | list of reverse proxy entries, see below |

Each `revproxy` entry supports the following options:

| Option        | Description |
|---------------|-------------|
| `urlpath`     | URL path to forward, e.g. `/admin/`. A path ending with `/` matches everything below it. |
| `target`      | URL of the backend, e.g. `http://internal.example.com:8080` |
| `stripprefix` | remove `urlpath` from the request path before forwarding it to the backend. The removed prefix is passed to the backend in the `X-Forwarded-Path` header (default false) |
| `servername`  | hostname to use for SNI and to verify the certificate of a `https` target against, instead of the hostname of `target`. Useful if the backend is reached by its container name, but the certificate is issued for the official hostname. |

The backend receives the `X-Forwarded-For`, `X-Forwarded-Proto`,
`X-Forwarded-Host` and `X-Origin-Host` headers.

Example:
```yaml
http: :80
https: :443
httpdir: /srv/www/htdocs
tlskey: /etc/mws/certs/privkey.pem
tlscert: /etc/mws/certs/fullchain.pem
revproxy:
  - urlpath: /admin/
    target: http://internal.example.com:8080
  # Strip the urlpath before forwarding and pass it to the backend
  # in the X-Forwarded-Path header (e.g. for Roundcube >= 1.6.1 with
  # $config['request_uri_field'] = 'HTTP_X_FORWARDED_PATH';)
  - urlpath: /roundcube/
    target: http://localhost:8000
    stripprefix: true
  # Connect to the backend via its container name, but verify the
  # certificate for the official hostname
  - urlpath: /app/
    target: https://example-pod:8443
    servername: server.example.org
```

More examples can be found in `contrib/`.

## Container

### Building your own container

To build your own container image:
```
run0 podman build --build-arg VERSION="$(cat VERSION)" --build-arg BUILDTIME=$(date +%Y-%m-%dT%TZ) -t mws .
```

### Run the container

Run the container image with http and https ports open, certificate is generated on the fly in memory on start:
```
run0 podman run -p 80:80 -p 443:443 thkukuk/mws --https :443
```


To specify a directory from where the static webpages are used:
```
run0 podman run -p 80:80 -p 443:443 -v /srv/www:/srv/www --rm --name mws thkukuk/mws --https :443 --dir /srv/www/htdocs
```
In this example we expect that on the host OS we have a directory structure below /srv/www which contains the web pages in the directory htdocs.
