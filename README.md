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

## Running

### Running daemon

`nsaproxy -c <conffile> -p <pidfile> --logfile <logfile>`

### Running foreground

`nsaproxy -f -c <conffile> -p <pidfile> --logfile <logfile>`

See [configuration validation](https://github.com/decryptus/nsaproxy/blob/master/docs/configuration-validation.md) for YAML schema
coverage and compatibility.
