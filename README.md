# nsaproxy project

Proxy for the PowerDNS API that dispatches DNS records to external providers
(AWS Route 53, CDNetworks).

Full documentation: <https://nsaproxy.readthedocs.io/>

## Quickstart

Using nsaproxy in Docker

`docker compose up -d`

See [docker-compose.yml](https://github.com/decryptus/nsaproxy/blob/master/docker-compose.yml)

## Installation

```sh
pip install nsaproxy
```

PyPI currently serves 0.1.58; the 0.1.59 and 0.1.60 PyPI uploads did not
complete. Until they are published, install 0.1.60 from its
[GitHub release](https://github.com/decryptus/nsaproxy/releases/tag/v0.1.60):

```sh
pip install https://github.com/decryptus/nsaproxy/releases/download/v0.1.60/nsaproxy-0.1.60-py3-none-any.whl
```

## Running

### Running daemon

`nsaproxy -c <conffile> -p <pidfile> --logfile <logfile>`

### Running foreground

`nsaproxy -f -c <conffile> -p <pidfile> --logfile <logfile>`

See [configuration validation](https://github.com/decryptus/nsaproxy/blob/master/docs/configuration-validation.md) for YAML schema
coverage and compatibility.
