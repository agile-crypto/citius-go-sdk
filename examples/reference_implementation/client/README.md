# Example: Reference implementation

This example serves as a demo and must be used with the server's reference implementation.

### Program optional arguments

| Flag | Description | Default |
| ---- | ----------- | ------- |
| `-tls` | Use TLS when connecting to the server | `false` |
| `-tls-ca` | Path to the CA certificate file for TLS | `$CITIUS_TLS_CA` |
| `-auth` | Use authentication when connecting to the server | `false` |
| `-addr` | Address of the Citius server | `$CITIUS_ADDR` |
| `-role` | Role to use for authentication (ADMIN, NOPERM, READONLY, TESTER) | `ADMIN` |
| `-auth-token-file` | Path to the authentication token file | `$SVC_<ROLE>_TOKEN_FILE`, where `<ROLE>` is the role used for authenticating |
| `-tls-server-name` | Server name for TLS verification | `$CITIUS_TLS_SERVER_NAME` |

Some of the default values are extracted from environment variables, whose names match those created by `make zitadel-up` in the server's reference implementation Makefile. 

**Usage examples**

```shell
TLS_CA="$(mkcert -CAROOT)/rootCA.pem" # Path to TLS CA certificate (default when using mkcert) 
ADDR=127.0.0.1:50051
ROLE=ADMIN
TOKEN_FILE=path/to/token/file
SERVER_NAME=""

go run main.go -tls -tls-ca $TLS_CA -tls-server-name $SERVER_NAME -addr $ADDR -auth -role $ADMIN -auth-token-file $TOKEN_FILE
```

### Using environment variables

**Expected environment variables**

As mentionned in the previous section, the following envrionment variables are expected to omit some options: 

| Env. variable | Description | Required when |
| ---- | ----------- | ---------- |
| `CITIUS_TLS_CA` | Path to the CA certificate file for TLS | TLS is enabled |
| `CITIUS_TLS_SERVER_NAME` | Server name for TLS verification | TLS is enabled |
| `CITIUS_ADDR` | Address of the Citius server | Always |
| `SVC_ADMIN_TOKEN_FILE` | Path to the authentication token file for ADMIN permissions | Auth is enabled |
| `SVC_NOPERM_TOKEN_FILE` | Path to the authentication token file for NOPERM permissions | Auth is enabled |
| `SVC_READONLY_TOKEN_FILE` | Path to the authentication token file for READONLY permissions | Auth is enabled |
| `SVC_TESTER_TOKEN_FILE` | Path to the authentication token file for ADMIN permissions | Auth is enabled | 

The remaining options are:
| Flag | Description | Default |
| ---- | ----------- | ------- |
| `-tls` | Use TLS when connecting to the server | `false` |
| `-auth` | Use authentication when connecting to the server | `false` |
| `-role` | Role to use for authentication (ADMIN, NOPERM, READONLY, TESTER) | `ADMIN` |

**Getting and sourcing environment variables**

After the initial Zitadel setup of the server's reference implementation (run with `make zitadel-up` or `cd SERVER_ROOT && ./bootstrap/zitadel/bootstrap.sh up`), all the environment variables are available at `SERVER_ROOT/bootstrap/zitadel/citius-zitadel.env`. This file can be sourced to have all the environment variables required to run this example set.

```shell
ENV_FILE=path/to/server/root/bootstrap/zitadel/citius-zitadel.env

## Without TLS, without auth, with ADMIN role
bash -c 'set -a; source $ENV_FILE; set +a; go run main.go --role ADMIN'

## With TLS, with auth
bash -c 'set -a; source $ENV_FILE; set +a; go run main.go --tls --auth --role ADMIN'
```