# ec2ipfixer

Project name: `ec2ipfixer`. Binaries: `ipfixer` and `ipfixer-creds`.

Update one or more AWS Security Group ingress rules with your current public IP.

The tool fetches your public IPv4 address and updates the target security group rule IDs
with a `/32` CIDR that matches that IP.

## Requirements

- Go 1.25+
- AWS credentials configured (environment variables, shared config, or IAM role)
- Security Group rule IDs to update (rule IDs are `sgr-...`, not just the group ID)

## Usage

Build and run:

```bash
go run ./cmd -config ipfixer.yaml
```

Optional flags:

- `-config`: Path to YAML config file (default: `ipfixer.yaml` in the current directory)
- `-dry-run`: If set, overrides config and runs without making changes
- `-version`: Print version and exit

## Configuration

Example `ipfixer.yaml`:

```yaml
region: ""
security_group_id: "sg-xxxxxxxx"
rule_ids:
  - "sgr-xxxxxxxx"
  - "sgr-yyyyyyyy"
ip_url: "https://checkip.amazonaws.com"
timeout: "10s"
dry_run: false
verbose: true
aws:
  access_key_encrypted: ""
  secret_key_encrypted: ""
  session_token_encrypted: ""
```

Field reference:

- `region`: AWS region to use. If empty, the AWS SDK resolves it from environment or shared config.
- `security_group_id`: Target security group ID (required).
- `rule_ids`: List of security group rule IDs to update (required). These are `sgr-...` IDs.
- `ip_url`: URL that returns your public IPv4 as plain text.
- `timeout`: Timeout for HTTP + AWS calls (Go duration format, e.g., `10s`, `1m`).
- `dry_run`: If true, prints changes without modifying AWS.
- `verbose`: If true, prints extra logs.
- `aws.access_key_encrypted`: Encrypted AWS access key ID (optional).
- `aws.secret_key_encrypted`: Encrypted AWS secret access key (optional).
- `aws.session_token_encrypted`: Encrypted AWS session token (optional).
  If both are empty, the AWS SDK default credential chain is used.

## Notes

- The script only updates IPv4 CIDR rules (`CidrIpv4`). Rules using prefix lists, IPv6, or
  security group references are not updated and will cause an error.
- Only ingress rules are supported.

## Examples

Dry run:

```bash
go run ./cmd/ipfixer -config ipfixer.yaml -dry-run
```

Use a config in another path:

```bash
go run ./cmd/ipfixer -config C:\\path\\to\\ipfixer.yaml
```

Generate encrypted AWS credentials:

```bash
go run ./cmd/ipfixer-creds -key AKIA... -token wJalrXUtnF...
```

Include a session token if you use temporary credentials:

```bash
go run ./cmd/ipfixer-creds -key AKIA... -token wJalrXUtnF... -session-token IQoJb3JpZ2luX2Vj...
```

## Versioning

We use SemVer Git tags (e.g., `v1.2.3`). The build uses `git describe --tags --always --dirty`
to embed the version string, so tag a release and push it:

```bash
git tag v1.0.0
git push origin v1.0.0
```
