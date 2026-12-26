# Secure Multi-Tier Architecture on AWS (KMS, Secrets Manager, CloudTrail, Config)

Graduation project for the AWS Solutions Architect - Associate (SAA-C03) course.
Defense-in-depth for a three-tier application (web, app, data): encryption at rest and in transit,
centralized secret management with rotation, API auditing, compliance monitoring with
auto-remediation, and least-privilege IAM. It maps to the **Security** domain of SAA-C03
and the **Security pillar** of the AWS Well-Architected Framework.

## Architecture

```mermaid
flowchart TB
  users(["Users"]) --> waf["WAF + Shield Standard"]
  waf --> alb["ALB (public subnets)"]

  subgraph VPC["VPC"]
    alb --> app["App tier: EC2 + Auto Scaling (private subnets)"]
    app --> rds[("RDS MySQL, encrypted (private subnets)")]
  end

  kms["KMS customer managed key (automatic rotation)"]
  kms -. encrypts .-> rds
  kms -. encrypts .-> ebs["EBS volumes (encryption by default)"]
  kms -. encrypts .-> s3["S3 bucket (SSE-KMS, TLS only)"]
  kms -. encrypts .-> secret["Secrets Manager"]
  kms -. encrypts .-> trailbucket["CloudTrail log bucket"]
  app --- ebs

  secret -->|"rotation Lambda"| rds
  cloudtrail["CloudTrail (multi-region, log file validation)"] --> trailbucket

  config["AWS Config (records all resources)"] --> rule["Config rule: restricted-ssh"]
  rule --> ssm["SSM Automation: auto-remediation"]

  iam["IAM roles + permission boundary"]
  scp["SCP: deny root user"]
  guard["GuardDuty"] --> hub["Security Hub (CIS, FSBP)"]
  config --> hub

  classDef doc stroke-dasharray: 5 5,color:#777;
  class alb,app,waf,guard,hub,scp doc
```

Dashed boxes are part of the reference design but were **not deployed** in the lab (see the status table).

> To redraw this in draw.io or Lucidchart, follow the same boxes and arrows and export the image into `docs/architecture.png`.

## Status: what is deployed and what is documented

| Control | Service | Status |
|---|---|---|
| Customer managed encryption key, automatic rotation, separated admin and user permissions | KMS | Deployed |
| Bucket encryption (SSE-KMS with Bucket Key), TLS-only bucket policy, versioning, public access blocked | S3 | Deployed |
| Encrypt every new volume by default with the CMK | EBS | Deployed |
| Encrypted database instance, not publicly accessible | RDS | Deployed |
| Credentials stored with the CMK, automatic rotation (Lambda) | Secrets Manager | Deployed |
| Multi-region trail, log file validation, SSE-KMS logs | CloudTrail | Deployed |
| Resource recording, `restricted-ssh` rule, auto-remediation via SSM Automation | Config | Deployed |
| Permission boundary tested with the IAM policy simulator | IAM | Deployed |
| Managed rule groups (core, SQL injection, known bad inputs) and a rate-based rule | WAF | Deployed (not attached; no ALB in the lab) |
| DDoS protection at layers 3 and 4 | Shield Standard | Automatic |
| Threat detection from CloudTrail, VPC Flow Logs and DNS logs | GuardDuty | Documented only (AWS free plan limitation) |
| Aggregated findings, CIS and AWS FSBP compliance score | Security Hub | Documented only (AWS free plan limitation) |
| Deny-root service control policy | Organizations / SCP | Documented only: `scp-deny-root.json` (creating an Organization would upgrade the free-plan account) |
| ALB, Auto Scaling app tier | Web and app tiers | Reference design only |

## Key decisions

**KMS key policy.** Administrators can manage the key but have no `Encrypt` or `Decrypt`. Key users can use it but cannot manage it. A separate statement lets AWS services create grants for persistent resources (EBS, RDS) with the `kms:GrantIsForAWSResource` condition. CloudTrail gets its own statement restricted by encryption context.

```json
{
  "Sid": "Allow CloudTrail to encrypt logs",
  "Effect": "Allow",
  "Principal": { "Service": "cloudtrail.amazonaws.com" },
  "Action": ["kms:GenerateDataKey*", "kms:DescribeKey"],
  "Resource": "*",
  "Condition": {
    "StringLike": {
      "kms:EncryptionContext:aws:cloudtrail:arn": "arn:aws:cloudtrail:*:<ACCOUNT_ID>:trail/*"
    }
  }
}
```

**Envelope encryption.** S3 calls `GenerateDataKey` on the CMK for each object, so the CMK never leaves KMS and never touches data directly. The `GenerateDataKey` and `Decrypt` events are visible in CloudTrail.

**Secrets rotation.** The application reads the `AWSCURRENT` version at connection time and never hardcodes a password. The rotation Lambda runs in the VPC and reaches Secrets Manager through an interface endpoint.

**Detect, then fix.** Config flags a security group that allows SSH from `0.0.0.0/0`, and an SSM Automation document removes the rule through a dedicated least-privilege role.

**Permission boundary.** A role with AdministratorAccess is still limited to S3 read, KMS decrypt and secret read, because effective permissions are the intersection of the identity policy and the boundary.

## Evidence

| Check | Screenshot |
|---|---|
| Key policy and rotation enabled | `docs/screenshots/kms-key-policy.png` |
| S3 object encrypted with SSE-KMS | `docs/screenshots/s3-sse-kms.png` |
| `GenerateDataKey` event in CloudTrail | `docs/screenshots/cloudtrail-generatedatakey.png` |
| RDS encryption enabled | `docs/screenshots/rds-encryption.png` |
| Secret rotation succeeded | `docs/screenshots/secrets-rotation.png` |
| Config rule noncompliant, then remediated | `docs/screenshots/config-remediation.png` |
| Policy simulator: boundary denies EC2 | `docs/screenshots/iam-boundary-simulator.png` |
| WAF web ACL rules | `docs/screenshots/waf-rules.png` |

## Services I documented but did not deploy

- **GuardDuty** analyzes CloudTrail management events, VPC Flow Logs and DNS logs. Finding names follow `ThreatPurpose:ResourceType/Name`, for example `Recon:EC2/Portscan` and `CryptoCurrency:EC2/BitcoinTool.B!DNS`.
- **Security Hub** aggregates findings from GuardDuty, Config and other services and scores the account against standards such as the CIS AWS Foundations Benchmark. It requires Config recording to be enabled first.
- **SCP**: the deny-root policy is in [`scp-deny-root.json`](scp-deny-root.json). SCPs never apply to the management account, only to member accounts.

## Cost and cleanup

Delete after testing: RDS instance, rotation Lambda stack and VPC interface endpoint, WAF web ACL, Config recorder, trails and their buckets, and finally schedule deletion of the KMS key (7 to 30 day waiting period).

## What I learned

- A key policy is the primary access control for a KMS key, and IAM policies only work if the key policy delegates to the account root.
- Encryption choices such as the RDS key and EBS volume encryption must be made at creation, and fixing them later means snapshot, encrypted copy, restore.
- CloudTrail answers who did what, Config answers what a resource looked like and whether it is compliant, and GuardDuty looks for threats.
- Security Hub and GuardDuty need a paid AWS account plan, and creating an Organization upgrades a free-plan account.

## Repository layout

```
README.md
scp-deny-root.json
docs/architecture.png          
docs/screenshots/
```
