# Cloud Misconfiguration Lab - Technical Writeup

## Attack Chain: Lambda iam:PassRole → Account Takeover

### Phase 1: Reconnaissance

**Objective**: Map the attack surface and identify vulnerable entry points.

The lab deploys a Lambda function (`cloud-misconfig-lab-vulnerable-app`) with an over-permissioned execution role. The role has:

```json
{
    "Effect": "Allow",
    "Action": "iam:PassRole",
    "Resource": "*"
}
```

**Critical Missing Condition**: No `iam:PassedToService` condition restricts which services can receive passed roles.

**Discovery via `reconnaissance.py`**:
- Enumerates all Lambda functions and their attached roles
- Identifies roles with `iam:PassRole` permission
- Flags public Lambda URLs (authorization: NONE)
- Finds S3 buckets with public policies
- Detects overly permissive security groups

**Key Finding**: The vulnerable Lambda's role can pass ANY role to ANY AWS service.

---

### Phase 2: Privilege Escalation

**Objective**: Exploit `iam:PassRole` to create a Lambda with admin privileges.

**The Exploit Chain**:

1. **Find admin target role**: The lab creates `cloud-misconfig-lab-admin-role` with:
   - `AdministratorAccess` policy attached
   - Trust policy allowing `lambda.amazonaws.com` to assume it
   - **Vulnerability**: Wildcard principal `AWS: "*"` allows cross-account assumption

2. **Create backdoor Lambda**: Using the vulnerable Lambda's `iam:PassRole`, we create a new Lambda function specifying the admin role ARN:

```python
self.lambda_client.create_function(
    FunctionName='admin-backdoor',
    Runtime='python3.11',
    Role='arn:aws:iam::ACCOUNT:role/cloud-misconfig-lab-admin-role',  # Exploit!
    Handler='index.handler',
    ...
)
```

3. **Execute payload**: The backdoor Lambda runs with admin privileges and:
   - Creates a new IAM user: `backdoor-admin-XXXX`
   - Attaches `AdministratorAccess` policy
   - Generates persistent access keys

**Why This Works**: AWS doesn't validate that the entity calling `CreateFunction` has permission to use the specified role. It only checks `iam:PassRole`, which our vulnerable Lambda has for `*`.

---

### Phase 3: Post-Exploitation

**Objective**: Maintain access and extract value.

With admin credentials, the attacker can:

| Action | Tool/Method |
|--------|-------------|
| Enumerate all IAM users | `aws iam list-users` |
| Dump S3 bucket contents | `aws s3 sync s3://bucket ./loot` |
| Create persistent backdoor users | `iam.create_user()` |
| Launch EC2 instances for pivoting | `run-instances` |
| Modify CloudTrail to hide tracks | `DeleteTrail` |

**Detection Evasion**: The lab's wide-open security group (`0.0.0.0/0` on all ports) allows the attacker to establish reverse shells or C2 channels without triggering VPC flow log anomalies.

---

### Azure Bonus Module

The Azure lab demonstrates parallel misconfigurations:

| AWS Misconfig | Azure Equivalent |
|-------------|----------------|
| `iam:PassRole` on Lambda | Function App with `Contributor` role at subscription scope |
| Public S3 bucket | Blob container with `blob` access type |
| Public Lambda URL | CORS `allowed_origins: ["*"]` |
| Hardcoded env vars | App Settings with plaintext secrets |

The Azure exploit chain:
1. Enumerate Function Apps with managed identities
2. Identify `Contributor` role assignments at subscription scope
3. Use the Function App's identity to access Key Vault secrets
4. Pivot to other resources in the subscription

---

### Remediation

| Vulnerability | Fix |
|-------------|-----|
| `iam:PassRole` on `*` | Add `iam:PassedToService` condition |
| Lambda URL without auth | Use `AWS_IAM` authorization |
| Public S3 bucket | Enable `BlockPublicAcls`, `BlockPublicPolicy` |
| Admin role with wildcard | Restrict `Principal` to specific account IDs |
| Wide security group | Use least-privilege CIDR blocks |

Example secure `iam:PassRole` policy:

```json
{
    "Effect": "Allow",
    "Action": "iam:PassRole",
    "Resource": "arn:aws:iam::*:role/Lambda-*",
    "Condition": {
        "StringEquals": {
            "iam:PassedToService": "lambda.amazonaws.com"
        }
    }
}
```

---

## References

- [AWS IAM PassRole Documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [Pacu Framework](https://github.com/RhinoSecurityLabs/pacu)
- [ScoutSuite](https://github.com/nccgroup/ScoutSuite)
- [AWS Lambda Security Best Practices](https://docs.aws.amazon.com/lambda/latest/dg/security-best-practices.html)
