# Security

## This is sample code

This project is sample code for demonstration and education. It is not production-ready.

It implements an authentication component: the tokens it issues are real Amazon Cognito tokens for your users. Before you use
it in production, review this file and [docs/security.md](docs/security.md), apply the production hardening recommendations
below, and run your own security testing, including a review of your verification page and approving app.

The `prod` profile in `samconfig.yaml` only turns on deletion protection for the user pool and table, point-in-time recovery for
the table, and turns off the admin password sign-in flow used for testing. It does not make the sample production-ready.

## Reporting a security issue

If you discover a potential security issue in this project, notify AWS/Amazon Security through the
[vulnerability reporting page](https://aws.amazon.com/security/vulnerability-reporting/). Do **not** create a public issue.

## Security design

[docs/security.md](docs/security.md) describes the trust boundaries, how each user type is bound to the approval, how codes and
tokens are stored, and the threat notes. The core rule is that tokens are issued once, and only to the user who approved the
device code.

## Trade-offs this sample accepts

Each item is a deliberate choice for a sample. Review each one for your deployment.

| Area | What the sample does | Why it matters | What to do for production |
| --- | --- | --- | --- |
| Approval throttling | `/device/authorize` and `/device/deny` share one API Gateway route limit for all callers. | A single caller can exhaust it and block real approvals. | Put Amazon CloudFront with AWS WAF rate-based rules per IP in front of the API, or use a REST API with usage plans. |
| AWS WAF | None. HTTP APIs don't support AWS WAF directly. | No per-IP limits, bot control or managed rule groups. | Same as above. |
| Self sign-up | Off (`AllowAdminCreateUserOnly: true`). Federated users are created on first sign-in. | With sign-up on, anyone could get a token that approves or denies devices, which makes code guessing and throttle exhaustion anonymous. | Keep it off unless your scenario needs it. If you turn it on, add AWS WAF rules, required email verification and Amazon Cognito threat protection. |
| Public device client | The device app client has no secret, so devices can refresh tokens. | Anyone with an approved device code and the username can complete the Cognito flow without the API, which bypasses policy in `beforeTokenIssue`. | Put rules that must not be bypassed in the VerifyAuthChallengeResponse trigger, or use a confidential client behind your own token endpoint. |
| Multi-factor authentication | Not configured on the user pool. | Approving a device has the same assurance as the approver's sign-in. | Turn on MFA for the approving app, and consider step-up authentication before approval. |
| Custom authentication scope | The triggers run for every `CUSTOM_AUTH` sign-in in the pool. | Another custom flow in the same pool would interact with them. | Use a dedicated user pool, or add app client checks to the triggers. |
| Federated user detection | Based on the `<UserPoolId>_<IdP>` group that Cognito adds unlinked federated users to. | Detection only selects the token path; it is not a security control. | Don't create groups with that prefix. |
| Unused federated tokens | If the device never collects them, the encrypted tokens are deleted with the record, but the refresh token stays valid in Cognito until it expires. | A refresh token exists that nobody holds. | Shorten `DeviceRefreshTokenDays`, or revoke expired sealed tokens from a DynamoDB Streams consumer. |
| Encryption keys | Lambda environment variables and federated tokens use customer managed AWS KMS keys. The table and log groups use AWS-owned or AWS managed keys. | Nothing secret is stored in clear text in the table or logs, but you don't control those keys. | Add customer managed keys for the table and log groups if your policies require it. Limit who can change key policies (`kms:PutKeyPolicy`). |
| Network placement | Lambda functions don't run in a VPC. | They only call public AWS endpoints. | Use a VPC with endpoints if your policies require it. |
| Concurrency | No reserved concurrency per function. | A traffic spike can use account-wide Lambda capacity. | Set reserved concurrency after load testing. |
| Test settings | The `dev` profile lets the phone client sign in with `ADMIN_USER_PASSWORD_AUTH`, for the end-to-end test. | Server-side password sign-in is for testing only. | Use `prod` settings, which turn it off. |
| Reference device client | `scripts/device-client.ts` calls the API URL from an environment variable. | It is a developer tool, run by the operator. It accepts only https (or localhost) and calls two fixed paths. | Don't run it as a service. |

## Production hardening checklist

- Put CloudFront and AWS WAF in front of the API, with per-IP rate limits on the approve and deny routes.
- Turn on MFA for the users who approve devices.
- Build the verification page so that users see the device name and confirm that the code matches their screen.
- Set token lifetimes for your devices, and give users a way to sign out a device (token revocation is on).
- Add CloudWatch alarms on API 4xx and 5xx rates, Lambda errors and throttles, and the Cognito `ThrottleCount` metric.
- Check your Cognito request rate quotas against expected pairings and refreshes.
- Keep dependencies up to date, and run your own static analysis and penetration testing.
