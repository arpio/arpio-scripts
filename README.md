# Arpio Automation Scripts

A collection of Python and PowerShell scripts for automating common tasks with [Arpio](https://arpio.io), an AWS disaster recovery service.

These scripts are intended for public usage by existing Arpio.io customers. Refer to the Setup Instructions and Usage guidelines at the top of each script file. Please contact support@arpio.io with any questions.

## Table of Contents

- [Prerequisites](#prerequisites)
- [Scripts Overview](#scripts-overview)
- [Query Audit Events](#query-audit-events)
- [List Application Details](#list-application-details)
- [Create API Key](#create-api-key)
- [Certificate Provisioning](#certificate-provisioning)
- [CloudFormation Template Update](#cloudformation-template-update)
- [Application Onboarding](#application-onboarding)
- [Resolver Rule Failover](#resolver-rule-failover)

---

## Prerequisites

- Python 3.9 or higher
- AWS credentials configured (for scripts that interact with AWS)
- Arpio account with appropriate permissions

---

## Scripts Overview

| Script | Purpose | Requires venv |
|--------|---------|---------------|
| `query-audit-events.py` | Retrieve Arpio audit events | Yes |
| `list-app-details.py` | List Arpio applications, their details, and resources | Yes |
| `create-api-key.py` | Create Arpio API keys | Yes |
| `provision_certs.py` | Automate ACM certificate provisioning | Yes |
| `create_validation_dns_entries.py` | Create DNS validation entries for certificates | Yes |
| `cfn-template-update.py` | Update CloudFormation access templates | No* |
| `onboard.py` | Bulk onboard applications from CSV | No* |
| `arpio_resolver_rule_failover.py`<br>`ArpioResolverRuleFailover.ps1` | Repoint a Route 53 Resolver rule from Arpio lifecycle events | No† |

\* Can run in AWS CloudShell without modification

† Deployed as an AWS Lambda function via SAM, rather than run from a workstation

---

## Query Audit Events

Retrieves Arpio audit events for a specified account within a given time frame.

### Setup

Run these commands from the folder that the GitHub repo was downloaded into:

```bash
cd ./arpio-scripts

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
# On Linux/Mac:
source venv/bin/activate
# On Windows:
venv\Scripts\activate

# Install dependencies
pip install click python-dateutil urllib3
```

### Usage

Set your API key as an environment variable:

```bash
export ARPIO_API_KEY="your-api-key-id:your-api-key-secret"
```

Basic usage:

```bash
# Query all events for an account
./query-audit-events.py <account-id>

# Query events within a time range
./query-audit-events.py <account-id> "2025-07-23" "2025-07-24"

# Query with specific timestamps (UTC)
./query-audit-events.py <account-id> "2025-07-23T19:55:10.001002Z" "2025-07-24T00:00:00Z"

# Use trace flag to see URLs being fetched
./query-audit-events.py <account-id> --trace
```

### Options

- `--api-hostname`: Override default API hostname (default: `api.arpio.io`)
- `--trace`: Print audit event query URLs to stderr

### Output

Events are printed to stdout in JSON Lines (JSONL) format, one event per line.

---

## List Application Details

Lists the Arpio applications in an account, or retrieves the details (including selection rules) and selected resources for one or all applications.

### Setup

Run these commands from the folder that the GitHub repo was downloaded into:

```bash
cd ./arpio-scripts

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
# On Linux/Mac:
source venv/bin/activate
# On Windows:
venv\Scripts\activate

# Install dependencies
pip install -r list-app-details/requirements.txt
```

### Usage

Set your API key as an environment variable:

```bash
export ARPIO_API_KEY="your-api-key-id:your-api-key-secret"
```

Basic usage:

```bash
# List the applications in an account
./list-app-details/list-app-details.py <account-id>

# Get the details and resources for a single application
./list-app-details/list-app-details.py <account-id> <application-id>

# Get the details and resources for every application in an account
./list-app-details/list-app-details.py <account-id> --all

# Use trace flag to see URLs being fetched
./list-app-details/list-app-details.py <account-id> --all --trace
```

### Options

- `--all`: Get details and resources for every application in the account (cannot be combined with `<application-id>`)
- `--api-hostname`: Override default API hostname (default: `api.arpio.io`)
- `--trace`: Print API query URLs to stderr

### Output

Results are printed to stdout in JSON Lines (JSONL) format:

- With only `<account-id>`: one application object per line
- With `<application-id>` or `--all`: one line per application, in the form `{"application": {...}, "resources": [...]}`

Parsing the output with jq:

```bash
# List the name and appId of every application
./list-app-details/list-app-details.py <account-id> | jq -r '[.name, .appId] | @tsv'

# Show each application's selection rules
./list-app-details/list-app-details.py <account-id> --all \
  | jq '{name: .application.name, selectionRules: .application.selectionRules}'

# List the selected resources (source arn/type and target arn) for an application
./list-app-details/list-app-details.py <account-id> <application-id> \
  | jq '.resources[] | {arn, type, sourceId: .source.id, targetArn: .target.arn}'
```

---

## Create API Key

Authenticates to an Arpio account and creates a non-interactive API key.

### Setup

Run these commands from the folder that the GitHub repo was downloaded into:

```bash
cd ./arpio-scripts

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
# On Linux/Mac:
source venv/bin/activate
# On Windows:
venv\Scripts\activate

# Install dependencies
pip install click urllib3
```

### Usage

```bash
./create-api-key.py <account-id> <email>
```

You'll be prompted for your password. The script will output the API key details, including the secret (which is only displayed once).

### Options

- `--password`: Provide password via command line (not recommended for security)
- `--api-hostname`: Override default API hostname (default: `api.arpio.io`)

### Example Output

```bash
./create-api-key.py RQDLgR8ar2ipEV0VbfQLno user@example.com

Created API key (the secret is only ever displayed ONE TIME, right here):
{
  "apiKeyId": "abc123...",
  "secret": "xyz789...",
  ...
}

Example command using curl to list configured API keys:
curl -H 'X-Api-Key: abc123...:xyz789...' 'https://api.arpio.io/api/accounts/RQDLgR8ar2ipEV0VbfQLno/apiKeys'
```

---

## Certificate Provisioning

Two scripts work together to automate ACM certificate provisioning for missing certificates in Arpio applications.

### Setup

Run these commands from the folder that the GitHub repo was downloaded into:

```bash
cd ./arpio-scripts

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
# On Linux/Mac:
source venv/bin/activate
# On Windows:
venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Step 1: Provision Certificates (`provision_certs.py`)

Queries Arpio for missing certificate issues and requests DNS-validated certificates via ACM.

#### Authentication

Like the other scripts in this repo, `provision_certs.py` supports two ways to authenticate to the Arpio API:

- **API key** (`-t api`): pass the key via `-k/--api-key` or the `ARPIO_API_KEY` environment variable.
- **Token** (`-t token`, the default): pass `-u/--username` and `-p/--password`, or set `ARPIO_USERNAME` / `ARPIO_PASSWORD`. Any missing credentials are prompted for interactively.

```bash
# API key authentication
python3 provision_certs.py \
  -a <arpio-account-id> \
  -t api \
  -k <api-key-id>:<api-key-secret> \
  -o dns_entries.json

# API key via environment variable
export ARPIO_API_KEY="<api-key-id>:<api-key-secret>"

# Call the script with API key authentication
python3 provision_certs.py \
  -a <arpio-account-id> \
  -t api \
  -o dns_entries.json

# Token (username/password) authentication
python3 provision_certs.py \
  -a <arpio-account-id> \
  -t token \
  -u <username> \
  -p <password> \
  -o dns_entries.json

# Interactive mode (will prompt for any missing credentials)
python3 provision_certs.py

# Dry run (test without making changes)
python3 provision_certs.py --dry-run
```

#### SSO Configuration

If your Arpio account uses SSO, token authentication can target your identity provider in one of two ways:

1. Set the `auth_url` variable at the top of the script:
   ```python
   auth_url = "https://api.arpio.io/api/auth/authenticate?identityProviderId=your-idp-id"
   ```

2. Use the `--auth-url` flag when running the script:
   ```bash
   python3 provision_certs.py \
     -a <arpio-account-id> \
     -t token \
     -u <username> \
     -p <password> \
     --auth-url "https://api.arpio.io/api/auth/authenticate?identityProviderId=your-idp-id" \
     -o dns_entries.json
   ```

API key authentication does not require the auth URL.

### Step 2: Create DNS Validation Entries (`create_validation_dns_entries.py`)

Creates the required DNS CNAME entries in Route53 for certificate validation.

```bash
# Using the output file from step 1
python3 create_validation_dns_entries.py -f dns_entries.json

# Dry run
python3 create_validation_dns_entries.py -f dns_entries.json --dry-run
```

### Options

**`provision_certs.py`:**
- `-a, --arpio-account`: Arpio account ID
- `-t, --auth-type`: Authentication type: `api` or `token` (default: `token`)
- `-k, --api-key`: Arpio API key in format `<keyId>:<secret>` (for API auth)
- `-u, --username`: Arpio username (for token auth)
- `-p, --password`: Arpio password (for token auth)
- `-o, --outfile`: Output file for DNS entries (default: print to console)
- `-d, --dry-run`: Test mode, don't create certificates
- `--auth-url`: SSO identity provider authentication URL for token auth (format: `https://api.arpio.io/api/auth/authenticate?identityProviderId=<your-id>`)

Environment variables: `ARPIO_API_KEY`, `ARPIO_USERNAME`, `ARPIO_PASSWORD`, and `ARPIO_API` (override API root URL).

**`create_validation_dns_entries.py`:**
- `-f, --entry-file`: Input JSON file from provision_certs.py
- `-d, --dry-run`: Test mode, don't create DNS entries

> Note: `create_validation_dns_entries.py` only talks to AWS (STS and Route53) and does not call the Arpio API, so it requires no Arpio authentication.

---

## CloudFormation Template Update

Updates CloudFormation access templates across all Arpio sync pairs. Can run in AWS CloudShell without setup.

### Setup (Optional)

If not using CloudShell:

```bash
# Ensure boto3 is installed
pip install boto3>=1.26.30
```

### Usage

Run these commands from the folder that the GitHub repo was downloaded into (or from AWS CloudShell, where the repo has been cloned):

```bash
# Using API key authentication
python3 cfn-template-update.py \
  -a <arpio-account-id> \
  --auth-type api \
  -k <api-key-id>:<api-key-secret>

# Using username/password authentication
python3 cfn-template-update.py \
  -a <arpio-account-id> \
  -t token \
  -u <username> \
  -p <password>

# Using environment variables
export ARPIO_API_KEY="<api-key-id>:<api-key-secret>"
python3 cfn-template-update.py \
  -a <arpio-account-id> \
  -t api
```

### Options

- `-a, --arpio-account`: Arpio account ID (required)
- `-t, --auth-type`: Authentication type: `api` or `token` (required)
- `-u, --username`: Arpio username (for token auth)
- `-p, --password`: Arpio password (for token auth)
- `-k, --api-key`: Arpio API key in format `<keyId>:<secret>` (for API auth)
- `-w, --max-workers`: Max parallel workers (default: 20)
- `--proxy`: Enable proxy support
- `-n, --debug-network`: Enable HTTP/S network debugging
- `-s, --stack-name`: CloudFormation stack name to create if it doesn't exist (default: `arpio-access`)
- `--aws-auth`: AWS authentication method: `role` (default) or `sso`
- `-r, --role-name`: IAM role to assume in each account for role-based auth (default: `OrganizationAccountAccessRole`)
- `--sso-config`: Path to JSON file mapping AWS account IDs to IAM role names (required for SSO)
- `--idp-id`: Google Identity Provider ID (required for SSO)
- `--sp-id`: Google Service Provider ID (required for SSO)

### Environment Variables

- `ARPIO_API_KEY`: API key for authentication
- `ARPIO_USERNAME`: Username for token authentication
- `ARPIO_PASSWORD`: Password for token authentication

### Using Google SSO for AWS Authentication

If you access AWS accounts via Google SSO with different IAM roles per account, use the `--aws-auth sso` option.

#### Prerequisites

```bash
npm install --global gsts @playwright/test
npx playwright install
```

#### SSO Config File

Create a JSON file mapping AWS account IDs to their IAM role names:

```json
{
  "123456789012": "my-admin-role",
  "987654321098": "other-admin-role"
}
```

#### Usage

```bash
python3 cfn-template-update.py \
  -a <arpio-account-id> \
  -t api \
  -k <api-key> \
  --aws-auth sso \
  --sso-config sso-roles.json \
  --idp-id <your-google-idp-id> \
  --sp-id <your-google-sp-id>
```

You can find your Google IDP ID and SP ID in your Google Workspace SAML application configuration for AWS.

The script will open a browser for Google authentication once per AWS account.

---

## Application Onboarding

Bulk creates Arpio applications and installs CloudFormation access templates from a CSV file.

### Setup (Optional)

If not using CloudShell:

```bash
# Ensure boto3 is installed
pip install boto3>=1.26.30
```

### CSV Format

Create a CSV file with the following columns:

| Column | Description | Example | Required |
|--------|-------------|---------|----------|
| `primary_environment` | Primary AWS account/region | `123456789012/us-east-1` | Yes |
| `primary_iam_role` | IAM role in primary account | `MyProdRole` | No |
| `recovery_environment` | Recovery AWS account/region | `987654321098/us-west-2` | Yes |
| `recovery_iam_role` | IAM role in recovery account | `MyRecRole` | No |
| `application_name` | Name for the Arpio application | `TestApp` | Yes |
| `recovery_point_objective (in minutes)` | RPO in minutes | `60` | No (default: 60) |
| `notification_email` | Email for notifications | `notify@example.com` | No |
| `tag_rules` | Space-separated tag key=value pairs | `key=value another=tag` | No (default: `arpio-protected=true`) |

### Example CSV

```csv
primary_environment,primary_iam_role,recovery_environment,recovery_iam_role,application_name,recovery_point_objective (in minutes),notification_email,tag_rules
123456789012/us-east-1,MyProdRole,987654321098/us-west-2,MyRecRole,TestApp,60,notify@example.com,key=value something=else and-a-third=true
123456789012/us-east-1,,987654321098/us-west-2,,AnotherApp,30,alerts@example.com,environment=production tier=critical
```

### Usage

Run these commands from the folder that the GitHub repo was downloaded into (or from AWS CloudShell, where the repo has been cloned):

```bash
# Using API key authentication
python3 onboard.py \
  --csv applications.csv \
  -a <arpio-account-id> \
  -t api \
  -k <api-key-id>:<api-key-secret>

# Using username/password authentication
python3 onboard.py \
  --csv applications.csv \
  -a <arpio-account-id> \
  -t <auth_type> (api or token)  \
  -u <username> \
  -p <password>

# Using environment variables
export ARPIO_API_KEY="<api-key-id>:<api-key-secret>"
python3 onboard.py \
  --csv applications.csv \
  -a <arpio-account-id> \
  -t api
```

### Options

- `-c, --csv`: Path to input CSV file (required)
- `-a, --arpio-account`: Arpio account ID (required)
- `-t, --auth-type`: Authentication type: `api` or `token` (required)
- `-u, --username`: Arpio username (for token auth)
- `-p, --password`: Arpio password (for token auth)
- `-k, --api-key`: Arpio API key in format `<keyId>:<secret>` (for API auth)
- `--proxy`: Enable proxy support
- `-n, --debug-network`: Enable HTTP/S network debugging (insecure, logs tokens)

### Environment Variables

- `ARPIO_API_KEY`: API key for authentication
- `ARPIO_USERNAME`: Username for token authentication
- `ARPIO_PASSWORD`: Password for token authentication
- `ARPIO_API`: Override API root URL (default: `https://api.arpio.io/api`)

### Process

The script runs in two phases:

1. **Application Creation**: Creates all applications in parallel
2. **Template Installation**: Installs CloudFormation access templates sequentially

---

## Resolver Rule Failover

An AWS Lambda function that repoints a Route 53 Resolver forwarding rule in response to
[Arpio lifecycle event notifications](https://docs.arpio.io/arpio-lifecycle-event-notifications),
so that DNS queries originating in your recovery environment reach the right Active Directory
domain controllers:

| Arpio phase | Resolver rule forwards to |
|---|---|
| `failover_test` | the domain controller(s) recovered **into the recovery environment** |
| `failover` | the **production** domain controller(s) |
| `standby` | the **production** domain controller(s) |

Unlike the other scripts here, this one is deployed as a Lambda function in your recovery
environment and is triggered by EventBridge rules on the `arpio-lifecycle-events-<ARPIO_ACCOUNT_ID>`
bus — it is not run from a workstation. Two equivalent implementations are provided; deploy one or
the other, not both against the same rule.

| Implementation | Runtime | SAM template |
|---|---|---|
| `python/arpio_resolver_rule_failover.py` | `python3.12` | `template-python.yaml` |
| `powershell/ArpioResolverRuleFailover.ps1` | `provided.al2023` + [PowerShell custom runtime](https://github.com/awslabs/aws-lambda-powershell-runtime) | `template-powershell.yaml` |

### Setup

Each SAM template deploys the function, its IAM role, the two EventBridge rules, and a log group.
Run these from the recovery account and region:

```bash
cd ./arpio-scripts/resolver-rule-failover

# Check the logic locally first - no AWS credentials or deployed function needed
./tests/test-handler.py
pwsh -File ./tests/Test-Handler.ps1

# Deploy (use template-powershell.yaml for the PowerShell version)
sam build --template template-python.yaml
sam deploy --guided --template template-python.yaml --stack-name arpio-resolver-rule-failover
```

### Parameters

- `ArpioAccountId` (required): used to address the `arpio-lifecycle-events-<id>` bus
- `ResolverRuleId` (required): the Resolver rule to manage
- `ProductionDcIps` (required): comma-separated production domain controller addresses
- `PwshRuntimeLayerArn` (PowerShell only): ARN of the PowerShell custom runtime layer
- `DnsPort`: forwarding port (default `53`)
- `ArpioApplicationId`: act only on one Arpio application's phase
- `DryRun`: defaults to `true`, so a first deployment logs its intended change without applying it

The `tests/` harnesses replay the sample Arpio events in `events/` against the real handler with
the Route 53 Resolver API stubbed out, so you can see what the function would do before deploying
anything.

See [resolver-rule-failover/README.md](resolver-rule-failover/README.md) for how the function
decides what to do, the EventBridge event patterns, verification steps, and the known limitations.

---

## Security Notes

- Never commit credentials to version control
- Use environment variables or secure credential stores for sensitive data
- API key secrets are only displayed once during creation - save them securely
- The `--debug-network` flag logs sensitive information and should only be used for troubleshooting

---

## License

Copyright 2024-2025 Arpio, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

---

## Support

For issues or questions about these scripts, contact Arpio support or refer to the [Arpio documentation](https://docs.arpio.io).