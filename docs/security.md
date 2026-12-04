# Security notes

## Trust boundaries

| Caller | Proves | Endpoint |
| --- | --- | --- |
| Device | Knows the `device_code` (256 random bits). | `/device/token` |
| Anyone | Nothing. Knows the public `client_id`. | `/device/code` |
| Signed-in user | A Cognito access token for the phone client. | `/device/authorize`, `/device/deny` |
| Cognito | Calls the triggers with the user and app client that signed in. | Triggers |

The security of the grant rests on one rule: **tokens are issued to the user who approved the code, once.** Each user type enforces it differently.

- **Native users.** The `VerifyAuthChallengeResponse` trigger enforces the rule with a single conditional write in DynamoDB. The write requires that the record is `APPROVED` with `authMethod = NATIVE`, was approved by the `sub` that is signing in, belongs to the app client that is signing in, has not expired, and has not been redeemed.
- **Federated users.** At approval, the API exchanges the authorization code and accepts the result only if the ID token's `sub` equals the approver's `sub`, `aud` is the device client, and `iss` is this user pool. When the device polls, one conditional write moves the record from `APPROVED` to `REDEEMED` and removes the sealed tokens. It returns them to exactly one caller.

## Design decisions

**Device codes are stored as SHA-256 hashes.** Someone who can read the table cannot poll with a stored value. The consequence is that the API cannot return an existing code to a device that asks again. A repeated request with the same `device_id` issues a new code and supersedes the old one. This avoids a flaw in designs that return the pending code for a known device ID: anyone who knows the device ID could obtain the code and receive the tokens once the real user approves.

**Redemption happens in Cognito's verify trigger, not in the API.** If the API marked the code as used after minting, two concurrent polls could both mint tokens. A conditional write inside the trigger lets exactly one succeed. If Cognito fails after the trigger accepted the code, the code is spent and the device must request a new one. That is the safe failure direction.

**Define and Create do not decide who gets in.** Cognito does not pass the `ClientMetadata` of `AdminInitiateAuth` to the Define and Create triggers (see the [AdminInitiateAuth reference](https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminInitiateAuth.html)). The device code therefore travels only as the challenge answer, to the Verify trigger, which also receives the `authType` marker from `AdminRespondToAuthChallenge`. The device code is not placed in `ClientMetadata`, because Cognito does not encrypt it.

**The device client is public.** A device cannot keep a secret, and a public client lets it refresh tokens directly with Cognito. The trade-off: anyone who holds an approved device code and the user's username can complete the Cognito flow without calling this API. This is no weaker than polling the API, because both need the device code. It does mean that policy you add in `beforeTokenIssue` can be bypassed. To enforce a rule such as a device limit without that bypass, do one of these:

- Put the rule in the `VerifyAuthChallengeResponse` trigger, before `redeem`.
- Make the device client confidential (`GenerateSecret: true`), store the secret in AWS Secrets Manager, add `SECRET_HASH` to the admin calls, and proxy refresh through your own endpoint.

**Federated tokens are exchanged at approval, not at polling.** An earlier design stored the authorization code and PKCE verifier in the table and exchanged them when the device polled. Exchanging during approval has three advantages. The identity check (`sub` of the ID token against the approver) happens while the approver is present, so a failure is reported to them. Nothing replayable is stored: a code plus its verifier is enough to get tokens. And the code is used within seconds of being issued, well inside its short lifetime.

**Federated tokens wait encrypted.** Between approval and collection, the token set is sealed with a new 256-bit data key from KMS and AES-256-GCM. The record key (`CODE#<hash>`) is both the KMS encryption context and the GCM additional data, so a sealed value can only be opened for the record that holds it. The key policy of `TokenKey` grants `kms:GenerateDataKey` only to the authorize function's role and `kms:Decrypt` only to the token function's role, both only for encryption contexts that start with `CODE#`. The account can administer the key but not use it, so no other IAM principal in the account can decrypt the tokens, even one with broad KMS permissions. The sealed tokens are removed on redemption and when a newer code supersedes the request.

**Unused federated tokens stay valid in Cognito until they expire.** If the user approves and the device never collects the tokens, the record expires and DynamoDB TTL deletes it, ciphertext included. Nobody can then read the tokens, but Cognito still considers the refresh token valid until `DeviceRefreshTokenDays`. If that matters, add a DynamoDB Streams consumer that opens expired sealed tokens and calls `/oauth2/revoke` before deletion, or shorten the refresh token lifetime.

**The ID token from the token endpoint is read without checking its signature.** The API receives it directly from the Cognito token endpoint over TLS, which authenticates the server ([OpenID Connect Core 1.0, section 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)). Tokens sent by a caller are never trusted this way: user identity always comes from the claims that the API Gateway JWT authorizer verified.

**User-type detection only picks a path.** The API treats a user as federated when the access token lists a `<UserPoolId>_<IdP>` group. A wrong classification can't grant access. A native user marked federated has no authorization code to present. A federated user marked native fails at `CUSTOM_AUTH`, and the Verify trigger rejects federated approvals anyway. Don't create your own groups with this prefix.

**Only the phone client can approve.** The JWT authorizer accepts tokens whose `client_id` is the phone client. A token issued to a device cannot approve another device. The handler also requires `token_use=access`, so an ID token is rejected.

**User-code errors are uniform.** Unknown, expired, ambiguous and already-decided codes all return `404 invalid_user_code`, so the response does not reveal which codes exist.

## Who can approve

Approving or denying a device needs an access token from the phone client, so it needs a user account in the pool.
The template turns self sign-up off (`AllowAdminCreateUserOnly: true`): only administrators create local users, and
federated users are created when they first sign in through an identity provider that you added. That keeps the code-guessing
and throttle-exhaustion attacks below limited to people who already have an account.

If your scenario needs self sign-up, turning it on makes both attacks anonymous: anyone can create an account, get a token and
call `/device/authorize` or `/device/deny`. In that case, add AWS WAF rate-based rules per IP in front of the API, require email
verification before sign-in, and consider Amazon Cognito threat protection.

## Guessing user codes

A user code has 8 characters from a 32-character alphabet: 2^40, about 1.1 trillion values. A code lives for 5 minutes and approving needs a signed-in user. The remaining risk is an authenticated attacker who tries many codes to approve a stranger's device, which would sign the device in as the attacker. That is a phishing-style attack on the device owner rather than a way into someone's account, but it is worth limiting:

- `/device/authorize` and `/device/deny` have their own, lower throttle. It is shared by all users, so a flood can also block real approvals.
- Add an AWS WAF rate-based rule per source IP. [HTTP APIs do not support AWS WAF](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-vs-rest.html), so put CloudFront with WAF in front of the API, or switch the API to a REST API. HTTP APIs also have no per-client throttling.
- Show the device name and a clear "Does this match your screen?" step on your verification page.

## Other notes

- **Logs contain no codes or tokens.** Access logs omit query strings, headers and bodies. Keep this when you add logging.
- **Dedicated user pool.** The Define trigger issues a custom challenge for every `CUSTOM_AUTH` sign-in and relies on the Verify trigger to reject. Only the device client enables `ALLOW_CUSTOM_AUTH`. If you add another custom flow to the pool, add a check on `callerContext.clientId` in the Define and Verify triggers, supplied through SSM Parameter Store or an environment variable. The template cannot set it directly because the triggers are part of the user pool and the client depends on the pool.
- **Revoking a device.** Refresh tokens can be revoked (`EnableTokenRevocation` is on). Call `RevokeToken` with the refresh token, or `AdminUserGlobalSignOut` to end all of a user's sessions. Track refresh tokens in the `onTokensIssued` hook if you need per-device revocation.
- **Federated sign-in in the app.** The device client lists only the federated IdPs, not `COGNITO`, so no one can sign in to the device client with a password through managed login. Federated approval relies on the app's browser session with the IdP. Use the system browser or an authentication session API, not an embedded web view, as [RFC 8252](https://datatracker.ietf.org/doc/html/rfc8252) recommends.
- **KMS keys.** `EnvKey` encrypts the Lambda environment variables. The account can encrypt and decrypt with it only through Lambda (`kms:ViaService`), which is what deploying and viewing functions needs. `TokenKey` is described above. Both keys rotate yearly. Key administrators in the account can still change a key policy, so limit `kms:PutKeyPolicy` in IAM.
- **TTL cleanup is not instant.** DynamoDB deletes expired items [typically within a few days](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/howitworks-ttl.html) after `ttl`. The code always checks `expiresAt`, so stale items are never accepted.
- **Eventual consistency.** The user-code index is eventually consistent. Approval of a code that was created milliseconds earlier can briefly return `invalid_user_code`. A retry succeeds.
- **IAM scope.** Each function has only the DynamoDB actions it needs. Only `DeviceTokenFunction` can call the Cognito admin APIs, and only on this user pool. Only the authorize and token functions can use the KMS key.
