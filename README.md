# Arpio Automation Scripts

A collection of Python scripts for automating common tasks with [Arpio](https://arpio.io), an AWS disaster recovery service.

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

\* Can run in AWS CloudShell without modification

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
pip install -r requirements.txt
```

### Usage

Set your API key as an environment variable:

```bash
export ARPIO_API_KEY="your-api-key-id:your-api-key-secret"
```

Basic usage:

```bash
# Query all events for an account
./query-audit-events.py -a <account-id>

# Query events within a time range
./query-audit-events.py -a <account-id> "2025-07-23" "2025-07-24"

# Query with specific timestamps (UTC)
./query-audit-events.py -a <account-id> "2025-07-23T19:55:10.001002Z" "2025-07-24T00:00:00Z"

# Use trace flag to see URLs being fetched
./query-audit-events.py -a <account-id> --trace
```

### Options

This script uses the standard Arpio authentication arguments shared across the
repo. It defaults to API-key authentication (`-t api`), reading the key from
`-k/--api-key` or the `ARPIO_API_KEY` environment variable; pass `-t token` to
authenticate with a username/password instead.

- `-a, --arpio-account`: Arpio account ID (required)
- `-t, --auth-type`: Authentication type: `api` or `token` (default: `api`)
- `-k, --api-key`: Arpio API key in format `<keyId>:<secret>` (or set `ARPIO_API_KEY`)
- `-u, --username` / `-p, --password`: credentials for token auth (or set `ARPIO_USERNAME` / `ARPIO_PASSWORD`)
- `--trace`: Print audit event query URLs to stderr

To target a non-default API host, set the `ARPIO_API` environment variable
(e.g. `export ARPIO_API="https://api.example.com/api"`).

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
pip install -r requirements.txt
```

### Usage

```bash
./create-api-key.py -a <account-id> -u <email>
```

You'll be prompted for your password. The script will output the API key details, including the secret (which is only displayed once).

### Options

This script uses the standard Arpio authentication arguments shared across the
repo. It defaults to token (username/password) authentication; pass `-t api`
with an existing key to create another one.

- `-a, --arpio-account`: Arpio account ID (required)
- `-t, --auth-type`: Authentication type: `api` or `token` (default: `token`)
- `-u, --username`: Arpio username/email (or set `ARPIO_USERNAME`)
- `-p, --password`: Arpio password (or set `ARPIO_PASSWORD`); prompted if not provided
- `-k, --api-key`: Arpio API key for `-t api` (or set `ARPIO_API_KEY`)

To target a non-default API host, set the `ARPIO_API` environment variable
(e.g. `export ARPIO_API="https://api.example.com/api"`).

### Example Output

```bash
./create-api-key.py -a RQDLgR8ar2ipEV0VbfQLno -u user@example.com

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