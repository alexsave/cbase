# Running a cbase product

How to run a product built on cbase, on each provider: `local` (`cbase serve`, on your machine or on one small VM) and `aws` (Lambda, DynamoDB, IoT Core and CloudFront).
Each provider ships its own templates and scripts; this guide strings them together.
The values that belong to one product's deployment are placeholders here:

| placeholder | what it is |
|---|---|
| `<product>` | the product's Makefile directory, the one that includes `cbase.mk` (`CBASE_PRODUCT`) |
| `<domain>` | the API's public name, for example `api.example.com` |
| `<account>`, `<region>` | the AWS account id and region; the templates assume `us-east-1` |
| `<stack>` | the CloudFormation stack: `cbase` for the aws provider, `cbase-vm` for the VM (each overridable) |
| `<bucket>` | the code bucket, `cbase-code-<account>-<region>` by default |

Every script below prints its usage from its header, which is the full reference: read it before running the script.
Paths are from the cbase root; a product that has cbase as a submodule runs them as `cbase/<path>`.

## 1. Before either provider

Build and test the product the way CI does: `make check` (and `make check-asan`) in `<product>`.
The deploy scripts refuse a tree that does not contain `origin/main` (`ops/require_main.sh`), so what ships is always a commit of main, never a branch that forked before a fix.
In a product, the repository checked is the product's (the superproject), since that is what is deployed.

### The ops settings file

The deploy scripts read their settings and secrets from one file outside the repository, through one reader (`ops/ops_env.sh`):

1. `$CBASE_OPS_ENV` when it is set;
2. else `~/.config/cbase/ops.env`;
3. else `ops/.env` (gitignored), when it is the only one there.

It is mode 0600 and holds only `CBASE_*` `NAME=value` lines; a value already in the environment wins over the file.
It lives outside the repository so that removing a worktree can never take the only copy of a secret.

The rule that matters: a secret is generated only for a stack that does not exist yet.
Against a live stack a fresh `CBASE_JWT_SECRET` would sign every user out and a fresh admin token would lock the console, so a missing secret there stops the run and says where to recover it from.
`ops/test/ops_env_test.sh` holds these rules.

## 2. The local provider on your machine

`cbase serve` is one process over one SQLite file; the README's quick start runs it.
Settings are `CBASE_*` variables (`core/src/config.h`; a start logs one summary line, and every setting with secrets redacted under `CBASE_LOG_LEVEL=debug`), or a file named by `CBASE_ENV_FILE` (docs/PLATFORM.md 2.10).
Outside `CBASE_DEV=1` it needs `CBASE_JWT_SECRET` (at least 32 characters) and `CBASE_PUBLIC_URL`, unless the app is storeless (docs/PLATFORM.md 2.7).
`CBASE_DB` is the database file (default `./cbase.sqlite`); a second `cbase serve` on the same file refuses to start.
`GET /health` is liveness and `GET /ready` readiness, when the app declares them (docs/PLATFORM.md 2.9).
Ctrl-C drains like SIGTERM: requests in flight finish, then the app's `serve_close` runs.

Backups (`providers/local/src/store/backup.h`): serve keeps the database in one place, a bucket or a directory, and restores the newest copy at start when the database file is missing.
It copies the database when it changed, every `CBASE_BACKUP_INTERVAL_S` seconds (default 60), under `CBASE_BACKUP_KEY` (default `cbase/latest.sqlite`).
Exactly one place is named; both settings together refuse the start.

| setting | default | range | what it does |
| --- | --- | --- | --- |
| `CBASE_BACKUP_BUCKET` | | a bucket name | The place is an S3 bucket (`CBASE_BACKUP_REGION`, default `us-east-1`). |
| `CBASE_BACKUP_DIR` | | an absolute or relative path | The place is this directory. It exists, is owned by the user serve runs as, is not writable by group or others, and is not the database's own directory; otherwise the start is refused and the log says what to run (`mkdir -m 700 DIR`, `chown`, `chmod go-w DIR`). |
| `CBASE_BACKUP_KEY` | `cbase/latest.sqlite` | a relative key of at most 255 characters, every segment a name (not empty, `.` or `..`) | The object the database is kept under. In a directory place it is not the database file itself (the start is refused: a backup would be written over it). |
| `CBASE_BACKUP_INTERVAL_S` | 60 | 1 to 86400 | Seconds between backups. |
| `CBASE_BACKUP_KEEP_DAYS` | 14 | 1 to 3650 | How many UTC days of daily copies are kept. |
| `CBASE_BACKUP_HOOK` | | the absolute path of an executable | Run after each daily copy (below). |
| `CBASE_BACKUP_HOOK_TIMEOUT_S` | 600 | 1 to 86400 | How long the hook may run before it is killed. |
| `CBASE_BACKUP_PING_URL` | | an `https://host[:port]/path` URL of printable characters, none of them a blank or `#` | The dead-man check-in (below). |

A bad value in any of these refuses the start with a sentence naming the setting.

Daily copies: besides the latest object, the first successful backup of each UTC day is also kept as `<key>.daily/<YYYY-MM-DD>` (in a directory place, a file under `CBASE_BACKUP_DIR`).
A day on which the database did not change still gets its daily, so each day has one.
A restart on a day that has its daily keeps no second one and sends no check-in: `<CBASE_DB>.backup-daily`, beside the database, holds the day of the last daily, when it was, the hook's last run, and the day whose hook has not finished (a directory place is asked for today's file too).
A hook that a crash or a restart cut short runs again on the first tick after the start.
A clock stepped back rewrites no earlier day's daily; the log says the clock is behind.
A clock that jumped forward more than two days past the last daily skips that run's sweep of old dailies, and the log names both days.
Dailies from `CBASE_BACKUP_KEEP_DAYS` days back and older are deleted when a new one is kept; a place that cannot delete keeps them and the log says so once.
A daily holds the SQLite database only: neither a write-behind manifest nor its segments.
A product with a write-behind layer backs that up itself.
To restore from a daily by hand, stop serve, copy the file to `CBASE_DB`, and start serve (a start finds the database and restores nothing).

The off-site hook: `CBASE_BACKUP_HOOK` is run after each daily copy with the copy's path (directory place) or its key (bucket place) as its one argument.
It is run by serve's child supervisor (`core/src/spawn.h`) from the backup's job thread: an argv, never a shell, so a path with a space or a semicolon arrives whole; in its own process group; stdin and stdout are not the server's; every other descriptor of serve's is closed in it.
Its environment is serve's minus these names:

- every name that starts with `CBASE_` (serve's own settings: `CBASE_JWT_SECRET`, `CBASE_ADMIN_TOKEN`, `CBASE_BACKUP_DIR`);
- every name that ends with `_SECRET`, `_KEY`, `_TOKEN` or `_PASSWORD` (`AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `STRIPE_SECRET_KEY`), in upper case as written.

`PATH`, `HOME`, `AWS_PROFILE`, `AWS_REGION`, `LANG` and the rest pass.
A hook that needs a credential reads it from a file of its own (an AWS profile, a key file named in the script), not from serve's environment.
The last lines of its stderr and its exit status are logged; what it writes on stdout is read and dropped, and a hook that writes more than 1 MiB on either is killed and counts as failed.
A hook that runs past `CBASE_BACKUP_HOOK_TIMEOUT_S` gets SIGTERM for its whole group and SIGKILL two seconds later; what it started is killed when it exits.
A failing hook counts as a failed off-site step and not as a failed backup: the daily stays, `off-site failed` rises, and the check-in (below) says fail.
A failed hook is tried again on later ticks, after 5 minutes, then 10, 20, 40 and 80, six runs in all (a restart keeps the count); then the log says once that it gave up on that day, and the next day's daily runs it again.

The check-in: `CBASE_BACKUP_PING_URL` (healthchecks.io's ping URL, say) gets a POST after each daily copy whose hook, if there is one, exited 0, and `<url>/fail` (before any query) after a failure.
A run of failed backups is told on the first and then on every tenth, not on every tick; the next successful backup says the check recovered (a POST to the plain URL), even when the day's daily is already done.
Set the check's period to a day plus a grace.
A check-in that does not get through is logged and never fails a backup.
The log names the host and never the URL.

The status: every backup writes one INFO line, `backup status: last ok <time>, last daily <time>, last off-site <time> ok|failed(exit N); since start ok=N failed=N dailies=N off-site ok=N off-site failed=N; last failure <time>: <reason>` (UTC, `never` before the first).
The last daily and the last off-site run come from the marker, so they are right after a restart; the counts are this process's own (`since start`).
After an upgrade from a marker that held only the day, `last daily` says the day until the next daily.
The status is `cb_backup_get_status` (`backup.h`, and `cb_backup_read_status` in `cbase/backup.h` for an app) and that INFO line per backup; the admin console's view of it comes later.

### An off-site hook for S3

`build/cbase-offsite-s3` is a hook (`CBASE_BACKUP_HOOK=/abs/path/build/cbase-offsite-s3`) that puts each daily into an S3 bucket.
It is built with the aws provider and uses cbase's own S3 client and SigV4 signer.
Its one argument is the daily's path, a file named `YYYY-MM-DD`; the object is `<prefix>daily/YYYY-MM-DD.sqlite`, and a later daily of the same date replaces it.
On success it writes `offsite-s3: put s3://BUCKET/KEY (N bytes)` on stderr and exits 0; a refusal or a failed put writes one line saying why and exits 1, which serve logs and counts as a failed off-site step.

Its credentials are in a config file, since serve's environment reaches a hook without `AWS_SECRET_ACCESS_KEY` and the other withheld names.
`OFFSITE_S3_CONF=/abs/path/offsite-s3.conf` in serve's environment file names it (the name is neither a `CBASE_` name nor one of the withheld suffixes, so it passes).
The config file is owned by the user that runs serve and has mode 600 (`chmod 600 PATH`); the hook refuses a file that group or other can read, and says so.
Blank lines, `#` lines and `[section]` lines are ignored; every other line is `key = value`, with each of these five keys exactly once:

```
[offsite]
aws_access_key_id = AKIA...
aws_secret_access_key = ...
region = us-east-1
bucket = my-backups
prefix = openloops/
```

The prefix ends with `/`, does not start with one, and has no `.` or `..` segment.
These credentials replace any `AWS_*` variable in the hook's environment.
An unknown key, a repeated key or a line of another shape is refused with its line number; the secret and the access key id are never written to the log.

The IAM user for the key needs `s3:PutObject` on `arn:aws:s3:::BUCKET/PREFIX*` and nothing else: no get, list or delete, so a stolen key cannot read or remove a backup.
A bucket with versioning on keeps every put, so a replaced daily stays recoverable.
Another destination (another machine, another cloud) is another hook: change `CBASE_BACKUP_HOOK` and nothing else, since the backup code knows no destination.

## 3. The local provider on a VM

`providers/local/ops/vm.yaml` is `cbase serve` on one EC2 t4g.nano: an IPv6-only VPC (no public IPv4 address, nothing to scan), an auto-scaling group of exactly one instance that claims a fixed address at boot, a security group that admits the serve port only from CloudFront, SSM instead of SSH, a versioned backup bucket, two alarms, and a CloudFront distribution in front (`StagingUrl`).
[providers/local/ops/VM_RUNBOOK.md](providers/local/ops/VM_RUNBOOK.md) is the detailed record: the boot chain, why IPv6-only, backups and restores, OS updates and cost.

### Create the stack

1. Build the static binary: `make serve-binary` in `<product>` (an arm64 Alpine container, so Docker is needed) gives `dist/cbase-serve-linux-arm64` and its `.sha256`.
2. Deploy, with the product's two names:

   ```
   CBASE_PUBLIC_URL=https://<domain> CBASE_VM_ORIGIN_DOMAIN=vm-origin.<your zone> \
     providers/local/ops/vm_deploy.sh dist/cbase-serve-linux-arm64
   ```

   It uploads the binary and the boot script to `<bucket>/vm/`, makes the VM's own secrets once as SSM SecureStrings under `/cbase-vm/env/` (never regenerated, never printed), and creates or updates the stack.
   It never reads the ops settings file: the VM keeps its secrets in SSM.
3. Point an AAAA record for `vm-origin.<your zone>` at the stack's `OriginIpv6` output.
   CloudFront reaches an origin by name, not address, and the fixed address keeps the record valid across instance replacements.
4. Check it: `providers/local/ops/vm_deploy.sh --verify` (the service is active, the binary's sha256, the instance's own `/health` and `/ready`, and `<PublicUrl>/health`), all through SSM Run Command, with no inbound port.

The stack's own distribution (`StagingUrl`) caches nothing and adds the origin secret header; to serve `<domain>`, put a distribution that holds `<domain>`'s certificate in front of the same origin name.

### Ship a new build

```
providers/local/ops/vm_release.sh dist/cbase-serve-linux-arm64    # upload, point at it, restart, verify
providers/local/ops/vm_release.sh --restart                       # run this tree's boot script again on the release named
providers/local/ops/vm_release.sh --verify                        # the checks only
```

`vm_release.sh` changes the code only, never the stack: it points `/cbase-vm/release/serve` at the new binary and runs the instance's boot stub through SSM, which fetches and checks it and restarts the service.
A boot-script or unit change ships the same way.
A restart drops open WebSockets; clients reconnect.
After the checks pass it prunes the bucket, keeping the new release and the one before it.

Rollback: run `vm_release.sh` on an older build of main, or point `/cbase-vm/release/serve` at an older `vm/cbase-serve-*` key and run `--restart`.
`ops/s3_prune.sh --dry-run vm` shows what a prune would delete.

### Day to day

- Shell: `aws ssm start-session --target <instance-id>` (needs the Session Manager plugin); the server's log is `journalctl -u cbase`.
- Alarms: subscribe an address to the `AlarmTopic` output (`aws sns subscribe ... --protocol email`).
- OS updates: the boot runs no package manager, so fixes arrive with new images: run `vm_deploy.sh` (it picks up the newest AL2023 image), then an instance refresh with `MinHealthyPercentage` 0, since the old instance holds the fixed address.
  A replacement restores the newest backup at start.
- Scale to zero: `CBASE_VM_DESIRED=0 providers/local/ops/vm_deploy.sh` (the instance and its disk go; the VPC, buckets and parameters stay).

## 4. The aws provider

`providers/aws/ops/cbase.yaml` is the whole backend in one stack: the DynamoDB table (provisioned inside the always-free 25 read and 25 write units, split 15/5/5 over the table and its two indexes, point-in-time recovery on, TTL on `expires_at`), the Lambda function (the static arm64 `bootstrap`, 256 MB, 60 s, reserved concurrency 30), its Function URL, realtime over IoT Core when `IotEndpoint` is set, an EventBridge schedule, CloudFront at `<domain>`, ten CloudWatch alarms and their SNS topic.
CloudFront sends `/mqtt` to IoT Core and everything else to the Function URL, so clients see one origin.

The template still carries two choices of the product it was first written for: one schedule, named `"scan"`, invoked every minute, and two cached public paths, `/v1/leaderboard` and `/v1/bots`.
An app with other schedules or cached paths edits those resources until the template takes them from the app.

### The first deploy

1. Give the AWS CLI credentials (`aws configure`, or `aws sso login` and `AWS_PROFILE`), and check that `aws sts get-caller-identity` prints `<account>`.
2. Request the certificate in us-east-1 (CloudFront reads certificates only there), add the CNAME it asks for at your DNS host, and wait for `ISSUED`:

   ```
   aws acm request-certificate --region us-east-1 --domain-name <domain> --validation-method DNS
   aws acm describe-certificate --region us-east-1 --certificate-arn <arn> --query Certificate.Status
   ```

3. Put the settings in the ops settings file: `CBASE_DOMAIN=<domain>`, `CBASE_CERT_ARN=<arn>`, and optionally `CBASE_ALARM_EMAIL`, `CBASE_ALLOWED_ORIGINS`, `CBASE_STACK`, `CBASE_TABLE`, `CBASE_FUNCTION_NAME`, `CBASE_CODE_BUCKET` and `CBASE_IOT` (the header of `providers/aws/ops/deploy.sh` lists every one and its default).
4. Start Docker (the build runs in an arm64 Alpine container), then:

   ```
   CBASE_PRODUCT=<product> providers/aws/ops/deploy.sh
   ```

   It creates the code bucket if missing, generates `CBASE_JWT_SECRET` and `CBASE_ADMIN_TOKEN` into the settings file for a new stack and writes them to SSM Parameter Store as SecureStrings (the function reads them at container start, never from its environment), builds and uploads the zip under a name carrying its sha256, runs a change set (refused when it would replace a resource, unless `CBASE_ALLOW_REPLACE=1`), and prints the outputs: `FunctionUrl`, `DistributionDomain`, `DistributionId`, `TableName`, `PublicUrl`.
   Keep a copy of the settings file in a password manager: losing the JWT secret signs everyone out.
5. Point a CNAME for `<domain>` at `DistributionDomain`.
6. Check that `https://<domain>/health` answers `ok cbase <version> mode=lambda ...`, and open `https://<domain>/admin` with the admin token when the app declares the console.

`deploy.sh` is also how a template change ships, and running it again with a new build deploys that build.
A product's own steps against the table after every deploy (seeding its rows, an import with `--import DIR`) are its `CBASE_DEPLOY_AFTER` command, run with temporary credentials, the stack's table and its distribution.

### Closing the origin

The Function URL and IoT Core's endpoint each have a public AWS hostname.
CloudFront adds `X-Cbase-Origin: <CBASE_ORIGIN_SECRET>` to everything it sends to either, and the function answers anything without it 403 before it reads the store (`core/src/config.h`); at IoT Core the custom authorizer refuses a connection without it.
Adding the secret, or rotating it, is two deploys, because the function changes at once and the distribution takes minutes:

```
CBASE_ORIGIN_ENFORCED=no providers/aws/ops/deploy.sh   # CloudFront starts sending it; nothing checks it yet
aws cloudfront wait distribution-deployed --id <DistributionId>
providers/aws/ops/deploy.sh                            # now the function refuses requests without it
```

### Ship new code

`providers/aws/ops/lambda_deploy.sh <product>/build/cbase-lambda.zip` ships a built zip (`providers/aws/ops/package.sh` makes it) without touching the template: it updates the stack on its previous template with only the code key changed, checks the function's code hash and `<PublicUrl>/health`, and prunes the bucket to this zip and the one before it.
Rollback is the same command on an older zip, or a stack update with the old `CodeKey`.

### Day to day

- Logs: every invocation ends with one `inv:` line (`providers/aws/src/main_lambda.c`): the status and time, `store=` (DynamoDB), `push=` (IoT Core) and `other=` (Lambda invoke, CloudFront, SSM), each as calls/ms/new connections.
  In CloudWatch Logs Insights on the function's log group:

  ```
  fields @timestamp, @message
  | filter @message like /inv: http/
  | parse @message /inv: http (?<method>\S+) (?<path>\S+) (?<status>\d+) ms=(?<ms>[\d.]+) after=(?<after>[\d.]+) store=(?<store_calls>\d+)\/(?<store_ms>[\d.]+)\/(?<store_dials>\d+) push=(?<push_calls>\d+)\/(?<push_ms>[\d.]+)/
  | stats count(*) as n, pct(ms, 50) as p50, pct(ms, 95) as p95, avg(store_calls) as store_calls by method, path
  | sort n desc
  ```

- Alarms: Lambda throttles, errors and concurrency, Function URL 5xx, invocations past 6000 in 5 minutes, the table's and each index's consumed units, and refused writes, mailed to `CBASE_ALARM_EMAIL` once its confirmation link is clicked.
- Lost secrets: read them back from SSM (`aws ssm get-parameter --name <SecretsPrefix>jwt-secret --with-decryption`), never generate new ones; the origin secret is the distribution's `X-Cbase-Origin` header value.
- The DynamoDB table survives a stack delete on purpose (the template retains it), so a second create with the same name needs the old table removed first.

### Cost

At a small product's volume Lambda, DynamoDB's provisioned 25 and 25 units, the Function URL, EventBridge Scheduler, CloudFront, ACM, ten alarms and SNS email are inside their always-free allowances.
Point-in-time recovery is not: $0.20 per GB-month of table, a fraction of a cent for a few MB.
IoT Core bills per million connection-minutes and messages after its first free year: cents a month.
Nothing checks the capacity split against the free allowance, so a change to it is checked by hand: the six numbers add up to at most 25 a side, the billing mode stays PROVISIONED, and no auto scaling (it would scale past 25 and bill).
`providers/aws/test/unit_dynamo.c` does hold the template's index names, key types and TTL attribute to the store's.

## 5. Deploying from CI

cbase's own CI (`.github/workflows/ci.yml`) builds and tests, and deploys nothing.
A product deploys from its own workflow with its own role, through GitHub's OIDC provider: on each push to main it builds the binary and runs `vm_release.sh` (local) or `lambda_deploy.sh` (aws).
`providers/aws/ops/role_covers_release.sh SCRIPT ROLE.yaml` fails when the script makes an AWS call the product's role template does not grant, so the two cannot drift; template changes stay hand steps with an operator's credentials.
Give the deploying workflow one concurrency group per ref with `cancel-in-progress: false` on main: `require_main.sh` lets the first attempt of a run on main deploy its own commit even when main has moved on (the run queued behind it deploys the newer one), and refuses a re-run, which would roll main back.

## 6. Running an MCP server with OAuth on your own machine

This is the steps to put an app that serves MCP behind HTTPS on a machine you own and add it to Claude as a custom connector.
The app is one with `cb_app.oauth_server` (docs/OAUTH.md section 4); the examples use `example/mcp_todo`, a todo list at `POST /mcp`, and `mcp.example.com` stands for your hostname.
Every shell command below was run against that example on a laptop, with `127.0.0.1` for the proxy; Caddy and Claude's own screens were not available there, and each place that depends on them says so.

### Quick start

1. Build the server on the machine: `make -C example/mcp_todo` (it makes `example/mcp_todo/build/cbase`).
2. Make the env file:

   ```
   umask 077
   printf 'CBASE_PUBLIC_URL=https://mcp.example.com\nCBASE_LISTEN=127.0.0.1:8642\nCBASE_TRUSTED_PROXIES=127.0.0.1\nCBASE_DB=/var/lib/mcp/data.sqlite\nCBASE_JWT_SECRET=%s\n' "$(openssl rand -hex 32)" > /etc/mcp.env
   ```

3. Start the server on loopback: `CBASE_ENV_FILE=/etc/mcp.env example/mcp_todo/build/cbase serve`.
4. Make the owner account, from the same machine, with the script of "Creating the owner account" saved as `signup.sh`:

   ```
   ./signup.sh http://127.0.0.1:8642 owner '<a password of your own>'
   ```

5. Put the Caddyfile of "TLS in front" in `/etc/caddy/Caddyfile` and start Caddy.
6. Check it: `curl -si -X POST https://mcp.example.com/mcp` answers `401` with a `WWW-Authenticate` that names `https://mcp.example.com/.well-known/oauth-protected-resource/mcp`.
7. In Claude: Settings, Connectors, Add custom connector, the URL `https://mcp.example.com/mcp`, and leave Advanced empty.

### The machine and its name

The machine needs a public hostname that resolves to it, and ports 80 and 443 open to the internet (the proxy gets its certificate over them).
`CBASE_PUBLIC_URL` is that name written the way a person types it into Claude, minus the resource path: `https://mcp.example.com`.
It is the OAuth issuer, every URL in the metadata is built from it, and a client compares it with the URL it was given, so it must be `https` and spell the host exactly as the connector's URL does.
An app served under a path prefix of a shared host writes the prefix too (`https://us-east-3.alexsave.com/openloops`; see "Under a path prefix").
Outside dev mode boot enforces this: it refuses to serve, with a sentence, unless the value is `https://` in lowercase, a host with an optional port and an optional path of letters, digits and `-` `.` `_` `~`, with no userinfo, trailing slash, query or fragment.
`CBASE_LISTEN=127.0.0.1:8642` keeps serve on loopback, where only the proxy reaches it.

### TLS in front

`cbase serve` speaks plain HTTP, so TLS is terminated in front of it, by a reverse proxy on the same machine or by a relay.
Caddy is the proxy used here: it gets and renews the certificate itself.
This is the whole Caddyfile (`/etc/caddy/Caddyfile`):

```
mcp.example.com {
    reverse_proxy 127.0.0.1:8642 {
        header_up -Forwarded
        header_up X-Forwarded-For {remote_host}
    }
}
```

Caddy 2.11.9 ran this block (and the Mac server's Caddyfile with the block added): `caddy validate` answered "Valid configuration".
A request that carried `Forwarded: for=198.51.100.7` and `X-Forwarded-For: 198.51.100.8, 198.51.100.9` reached the backend with no `Forwarded` header and with `X-Forwarded-For: 127.0.0.1`, the connecting address.
Run `caddy validate --config /etc/caddy/Caddyfile` before starting it on your own file.

The two `header_up` lines matter because every rate limit and lockout is per client address, and serve takes that address from a forwarded header.
`CBASE_TRUSTED_PROXIES=127.0.0.1` makes serve believe the `Forwarded` (`for=`) or `X-Forwarded-For` header of a request that arrives from the proxy on this host (a header from any other peer is ignored).
Serve reads `Forwarded` first when it has a `for=`, else `X-Forwarded-For`, and takes the right-most entry that is not itself a trusted proxy.
So the proxy must overwrite whatever a client sent, and must never append to it, or a client writes its own address into the header and gets a limit of its own for every request.
Serve was run with `CBASE_TRUSTED_PROXIES=127.0.0.1` and `CBASE_OAUTH_REGISTER_BURST=2`, and sent `POST /register` requests from the same address with three header shapes:

```
a different Forwarded: for=203.0.113.N per request     201 201 201 201
a different X-Forwarded-For per request                201 201 201
one constant X-Forwarded-For (what the Caddyfile makes of one client)   201 201 429
```

The first two rows are what a proxy that passes client headers through allows, and the last is the Caddyfile's.
`header_up -Forwarded` deletes a client's `Forwarded` header, which Caddy would otherwise pass through and serve would read first, and `header_up X-Forwarded-For {remote_host}` sets the header to the connecting address, replacing any value the client sent.

On the Mac server (`providers/local/ops/MAC_RUNBOOK.md`), Caddy is already installed and running on ports 80 and 443 as `com.cbase.mac-caddy`, with the certificate, the access log and the firewall rule set up by `mac_setup.sh`.
Do not write a second Caddyfile there.
Add the OAuth server as one more block of `/etc/cbase-mac/Caddyfile` (the source is `providers/local/ops/mac_Caddyfile`), under its own name, with the two `header_up` lines above:

```
mcp.{$CBASE_MAC_DOMAIN} {
    import access_log
    reverse_proxy 127.0.0.1:8642 {
        header_up -Forwarded
        header_up X-Forwarded-For {remote_host}
    }
}
```

Set `CBASE_PUBLIC_URL` to that name written out (`https://mcp.<the domain given to mac_setup.sh>`), and give the name a DNS record that points at the house, as the domain itself has.
The block is in the Mac server's Caddyfile as a comment, and it is not live until someone turns it on.

A relay on another host (a tunnel or a load balancer) connects to serve from its own address.
List that address, or the small private range it comes from, in `CBASE_TRUSTED_PROXIES` (a comma list of addresses and CIDRs, for example `10.0.0.5` or `10.0.0.0/28`), and bind serve to the interface it reaches (`CBASE_LISTEN=10.0.0.7:8642`) instead of loopback.
The relay must write one of the two headers with the connecting client's address only, replacing the client's.
List only what you run: every address in the list is trusted to name any client.

### Under a path prefix

One host can serve several apps, each under its own prefix: `https://us-east-3.alexsave.com/openloops` for this app.
The proxy strips the prefix before the app, and `CBASE_PUBLIC_URL=https://us-east-3.alexsave.com/openloops` makes every URL the app writes carry it (the forms, the endpoints, the issuer and the resource).
The two metadata documents are the exception, because RFC 9728 section 3.1 and RFC 8414 section 3.1 put the well-known segment between the host and the path: a client asks the host for `/.well-known/oauth-protected-resource/openloops/mcp` and `/.well-known/oauth-authorization-server/openloops`, and the proxy hands those two to the app unchanged.
`curl -si -X POST https://us-east-3.alexsave.com/openloops/mcp` then answers `401` with a `WWW-Authenticate` that names `https://us-east-3.alexsave.com/.well-known/oauth-protected-resource/openloops/mcp`.
The Caddyfile (`caddy validate` answered "Valid configuration" for it, Caddy 2.11.9), with the same two `header_up` lines as above:

```
us-east-3.alexsave.com {
    handle_path /openloops/* {
        reverse_proxy 127.0.0.1:8642 {
            header_up -Forwarded
            header_up X-Forwarded-For {remote_host}
        }
    }
    handle /.well-known/oauth-protected-resource/openloops/* {
        reverse_proxy 127.0.0.1:8642 {
            header_up -Forwarded
            header_up X-Forwarded-For {remote_host}
        }
    }
    handle /.well-known/oauth-authorization-server/openloops {
        reverse_proxy 127.0.0.1:8642 {
            header_up -Forwarded
            header_up X-Forwarded-For {remote_host}
        }
    }
}
```

On the Mac server, `providers/local/ops/mac_app.sh` installs the app with this site under its prefix (`mac_app.caddy`), its LaunchDaemon and its env file: providers/local/ops/MAC_RUNBOOK.md "Running a cbase app".
The details of each URL are in docs/OAUTH.md section 4.1.

### The env file and secrets

Settings come from the environment or from a file named by `CBASE_ENV_FILE` (docs/PLATFORM.md section 2.10), `KEY=VALUE` lines, and a variable already in the environment wins.
`CBASE_JWT_SECRET` is at least 32 characters; `openssl rand -hex 32` makes 64.
Keep the file mode 0600 (the `umask 077` in the quick start) and owned by the user that runs serve, outside any repository.
The same value must be in the file on every start: a new one signs everyone out (see "Rotating the secret").
The database is the SQLite file `CBASE_DB` names, its directory must be writable by that user, and a second `cbase serve` on the same file refuses to start.

### Creating the owner account

Accounts are made at `POST /v1/auth/signup`, whose body is binary (`client/include/cbase/auth_wire.h`): the byte 1 (`CBW_V`), the byte 1 (`CBW_SIGNUP`), a length byte and the username, a length byte and the password.
The script `signup.sh` builds those bytes with `printf` and posts them with `curl --data-binary`:

```
#!/bin/bash
# usage: signup.sh <base url> <name> <password>
set -eu
url=$1; name=$2; pw=$3
body() { printf '\001\001'; printf "\\$(printf '%03o' "${#name}")%s" "$name"; printf "\\$(printf '%03o' "${#pw}")%s" "$pw"; }
body | curl -sS -o /dev/null -w '%{http_code}\n' --data-binary @- -H 'Content-Type: application/octet-stream' "$url/v1/auth/signup"
```

Run it against `http://127.0.0.1:8642` before the proxy is up, so the server is not yet reachable from outside.
The answer is `200` for an account made, `409` for a name already taken, `403` once the owner's account exists on a product that serves one person (below), `429` after 5 sign-ups from one address in an hour, and `400` for a refusal.
The password rules are the platform's: at least 8 characters, at most 72 bytes, not one of the most common passwords (`password` is refused), and not the username.
The username is at most 64 bytes.
Both lengths are one byte and the script counts characters, so it is for names and passwords of ASCII text.
Sign in to the connector with the same name and password.

The other way is `CBASE_OAUTH_ALLOW_SIGNUP=1` for the first run only.
The login page then offers "Create account", and the first person to connect makes the owner account on the page itself.
That works with `auth_routes` off, and was run so.
On a product that serves one person the page offers it only until that account exists (below); on any other product, remove the setting, and restart, as soon as the account exists: while it is on, anyone who reaches the login page can make an account (limited to 5 an hour from one address and 60 an hour in all).

### One account, enforced by the server

A product used by one person (openloops) sets `one_account` in its `cb_app` (`core/include/cbase/app.h`), and from then on the server makes exactly one account, ever: no setting turns it off.
The first account is made the normal way, by `signup.sh` above or by the login page with `CBASE_OAUTH_ALLOW_SIGNUP=1`.
Once it exists, every way of making another is refused by the store itself, in the same transaction as the insert, so two sign-ups racing on an empty database make one account between them:
- `POST /v1/auth/signup` answers `403` with the account code `CBW_ACCOUNT_E_CLOSED` (`client/include/cbase/auth_wire.h`);
- the OAuth login page stops offering "Create account", and a sign-up step sent anyway answers `403` with "Sign-up is closed";
- Sign in with Apple refuses an identity no account has with `CBW_ACCOUNT_E_CLOSED`, while an identity linked to the owner's account signs in as before.
Deleting the owner's account opens the server to one new account again.
Leaving `CBASE_OAUTH_ALLOW_SIGNUP=1` and `auth_routes` on is then harmless, though the steps below still narrow what the server answers.

### Closing public signup

While the app sets `auth_routes`, anyone who reaches `/v1/auth/signup` can make an account (rate limited as above), and an account is all the login page asks for.
A product that sets `one_account` has this closed by the server once its owner exists (above).
For a server that has one owner on a product that does not set it, make the owner first and then turn the account routes off.
The OAuth login does not need them: `cb_app.oauth_server` is enough, and the account module is built whenever the app keeps the platform's store.
This was run: a build of `example/mcp_todo` with `.auth_routes = false`, on the database that already held the owner, answers `404` at `/v1/auth/signup`, and the owner's whole OAuth trip (registration, login, consent, token, a `tools/call` at `/mcp`) works.
So the steps are: make the owner with `auth_routes` true, change the app's `.auth_routes = true` to `false` in its `cb_app`, rebuild and restart.
An app that never needs signup leaves `auth_routes` out from the start and makes its owner with `CBASE_OAUTH_ALLOW_SIGNUP=1`.

### Adding the connector in Claude

In Claude: Settings, Connectors, Add custom connector.
Enter the URL `https://mcp.example.com/mcp`, the `CBASE_PUBLIC_URL` and the resource path, and leave Advanced empty (it holds a client id and secret for a server that does not offer dynamic registration, and this one does).
Claude's side of this was read from its documentation (docs/OAUTH.md section 8) and has not been run against a live connector.

The person sees:
1. A browser page from your server, "Sign in", with the name that the application gave itself and the host it sends the browser back to.
   They type the owner's username and password.
2. A page, "Allow access?" (a product with its own look asks "Allow this app to use your <product>?"), with the application's name, the host, what it can do and who is signed in.
   They press Allow, and the browser returns to Claude, which now lists the connector's tools.

Disconnecting is done in the same Connectors list in Claude.
Whether Claude revokes the tokens at the server when it does is **unverified**, so treat the tokens as still live until they expire (an access token in an hour, the session in 180 days at most) and end them from the server side.

To revoke every session (the OAuth ones and the first-party ones), stop serve and run, with the `sqlite3` command line tool:

```
sqlite3 /var/lib/mcp/data.sqlite 'UPDATE sessions SET revoked = 1;'
```

then start serve again.
This was run: an access token that worked before answers `401` after it, and the refresh token answers `invalid_grant`, so each connector asks the person to sign in again.
To end one person's sessions, add `WHERE user_id = (SELECT id FROM users WHERE username_key = 'OWNER')` (the name in capitals, for an ASCII name).
A client that calls `POST /revoke` ends its own session the same way, at once.

### Claude's outbound addresses

Claude's connectors reach your server from `160.79.104.0/21` and `153.61.208.0/20` (IPv4 only), as Claude's documentation lists them.
A firewall may admit only those ranges to `/mcp`, `/token`, `/register`, `/revoke` and the `/.well-known/` paths.
The person's own browser calls `/authorize` from its own address, so that path stays open to everyone, and Claude Code calls from the machine it runs on, so a rule that lists Claude's ranges is for the cloud connector only.
The server does not filter on any address.

### Reading the logs

Serve writes its log to stderr, one line per event; under a service manager the manager keeps it (`journalctl -u <your unit>` under systemd).
The OAuth events, as written by the run of this section:

```
INFO  oauth: oauth register: client c_QH7g... (1 redirect URIs)
INFO  oauth: oauth login: client c_QH7g...: password accepted      (or: refused, account locked)
INFO  oauth: oauth consent: client c_QH7g...: allowed, code issued (or: denied)
INFO  oauth: oauth token: client c_QH7g...: code exchanged         (or: refreshed, refresh token refused)
INFO  oauth: oauth revoke: client c_QH7g...
INFO  oauth: rate limit oauth login per address: <address>
WARN  oauth: oauth code used twice: client c_QH7g...
WARN  auth: session <id>: a consumed refresh token was presented; session revoked
```

The lines carry client ids and outcomes, never a code, a token or a password.
The two `WARN` lines are the ones to read: a code used twice, and a refresh token replayed past its 10 second grace, each ended the session it belonged to.
`CBASE_LOG_LEVEL=debug` lists every setting at the start, secrets redacted.
A `rate limit` line names the address the limit counted, so after the proxy is set up it must be a client's address and never `127.0.0.1`.

### Rotating the secret

`CBASE_JWT_SECRET` signs the access tokens and, through a derived key, the login and consent forms.
A new value ends every access token at once and every form that was open; a connector then asks `/token` for a new one with its refresh token, and the refresh tokens survive, because they are stored as plain hashes and the secret is not part of them.
This was run: after a restart with another secret, the old access token answered `401` and the old refresh token was exchanged for a new pair.
So a rotation signs nobody out of an OAuth connector, and a first-party client signs in again if it cannot refresh.
Sign in with Apple's stored grants are sealed with a key derived from the secret, so with that feature on, a new secret makes them unrevocable (docs/AUTH_APPLE.md section 3.4).
To end every session, as for a lost device, use the `UPDATE sessions` above, and rotate the secret as well when it itself may have leaked.
