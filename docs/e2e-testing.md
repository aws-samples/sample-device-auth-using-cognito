# End-to-end test guide

This guide tests the whole flow against a deployed dev stack: native users, then federated users.
The unit tests mock Cognito, DynamoDB and KMS. This guide checks the behavior that the mocks assume.

Do not run it in a production account. It creates users, an extra user pool and AWS KMS keys.

## What this proves

| Phase | Proves |
| --- | --- |
| 1. Deploy | The template, both KMS key policies and the Cognito triggers deploy |
| 2. Smoke test | Cognito runs the Define and Create triggers without `ClientMetadata`, which the design depends on |
| 3. Native happy path | A user approves on a phone and the device receives Cognito tokens |
| 4. Native checks | One-time use, binding to the approving user, polling rules, expiry, token types, nothing secret at rest |
| 5. Federated setup | A second user pool acts as an external OIDC provider |
| 6. Federated happy path | A federated user approves with an authorization code and the device collects sealed tokens |
| 7. Federated checks | Wrong-user codes, replay, and the KMS policy |
| 8. Clean up | |

Run every command in one terminal, in order. Commands are written without inline comments so you can paste them
into zsh. Nothing in this guide needs `setopt interactive_comments`.

## 0. Before you start

Confirm that you are in a sandbox account and Region.

```bash
aws sts get-caller-identity
```

Set the variables. `REGION` must match `region` in `samconfig.yaml`.

```bash
export REGION=us-east-1
export STACK=cognito-device-auth-dev
umask 077
```

You need `aws` (CLI v2), `sam`, `curl`, `openssl` and `python3`. All are on a standard Mac except `sam`
(`brew install aws-sam-cli`).

The helpers live in `scripts/e2e-env.zsh`. After the stack exists, run this in **every new terminal**:

```bash
source scripts/e2e-env.zsh
```

It defines `jwt`, `pkce`, `new_code`, `poll`, `approve`, `deny`, `native_login`, `fn_logs`, `table` and `authorize_url`. It also reads the
stack outputs into `API_URL`, `POOL`, `DEVICE_CLIENT`, `PHONE_CLIENT`, `TABLE` and `COGNITO_DOMAIN`, and reloads the saved test passwords.
Before the stack exists (step 1), it prints errors for the missing outputs. That is expected, and you source it again afterwards.

## 1. Deploy

Set `VerificationUri` in `samconfig.yaml` first. Any HTTPS URL works for this test. Export the same value, because step 5 passes it again.

```bash
export VERIFICATION_URI=https://example.com/device
export SAM_CLI_TELEMETRY=0
npm ci
npm test
npm run lint
npm run build
sam deploy --config-env dev
```

`sam deploy` lists the changes and asks `Deploy this changeset? [y/N]`. Answer `y`.

Expect: `Successfully created/updated stack`. Typical failures:

| Error | Cause |
| --- | --- |
| `KMS ... AccessDenied` or `Lambda was unable to decrypt` while creating a function | The `EnvKey` policy or your deploy role. Your deploy role needs `kms:CreateGrant`, `kms:Encrypt` and `kms:Decrypt` through IAM as well |
| `Circular dependency` | The key policies refer to a role that depends on the user pool. Report it, because cfn-lint should have caught it |

Load the helpers and the stack outputs.

```bash
source scripts/e2e-env.zsh
```

Expect: five stack values, then `PW=` and `FED_PW=` empty for now.

Create two native users and a password. The password is saved in a file that only you can read (mode 600), so a new terminal can reuse it. The `umask 077` in the subshell is what makes the file private, so keep it if you change the command.

```bash
export PW="$(openssl rand -base64 18)Aa1!"
( umask 077; printf '%s\n' "$PW" > ~/cognito-device-auth-test-password.txt )
for u in alice@example.com bob@example.com; do aws cognito-idp admin-create-user --region $REGION --user-pool-id $POOL --username $u --user-attributes Name=email,Value=$u Name=email_verified,Value=true --message-action SUPPRESS --query User.Username --output text; aws cognito-idp admin-set-user-password --region $REGION --user-pool-id $POOL --username $u --password "$PW" --permanent; done
```

Expect: two usernames (UUIDs) printed, no errors.

## 2. Smoke test: Cognito triggers

This is the first check to run. The design assumes that Cognito runs the Define and Create triggers on the first call
even though `ClientMetadata` from `InitiateAuth` is not passed to them.

```bash
aws cognito-idp initiate-auth --region $REGION --client-id $DEVICE_CLIENT --auth-flow CUSTOM_AUTH --auth-parameters USERNAME=alice@example.com --query '[ChallengeName,length(Session)]' --output text
```

Expect: `CUSTOM_CHALLENGE` and a number greater than 100. If this fails, stop and report the error. Likely errors:

| Output | Meaning |
| --- | --- |
| `Custom auth lambda trigger is not configured` | The triggers are not attached to the user pool |
| `UnexpectedLambdaException` | A trigger crashed. Run `fn_logs DefineAuthChallengeFunction` and `fn_logs CreateAuthChallengeFunction` |
| `NotAuthorizedException` | Define set `failAuthentication`. Check the Define logs |

## 3. Native happy path

Terminal A starts the reference device. It prints a user code and waits.

```bash
API_URL=$API_URL DEVICE_CLIENT_ID=$DEVICE_CLIENT npm run device:simulate -- tv-happy "Living room TV"
```

Terminal B approves it. Replace `ABCD-2345` with the code from terminal A. The variables from step 1 must be set there too,
so run the exports and the helper block again, or use a second tab of the same session.

```bash
read ACCESS IDTOKEN <<< "$(native_login alice@example.com)"
approve "$ACCESS" '{"user_code":"ABCD-2345"}'
```

Expect: terminal B prints `{"status":"approved"}  HTTP 200`. Terminal A prints `Signed in. Access token valid for 3600 seconds. Refresh token received: true.` within one polling interval.

Check what the approver token looks like.

```bash
jwt "$ACCESS"
```

Expect: `token_use` is `access`, `client_id` is the phone client, and `cognito:groups` is absent.

## 4. Native checks

Each check uses its own `device_id`, because a device has at most one active code.

### 4.1 Polling, tokens and refresh

```bash
new_code tv-a
poll
poll
```

Expect: first `HTTP 400 authorization_pending`, second immediately after `HTTP 400 slow_down`.

```bash
read ACCESS IDTOKEN <<< "$(native_login alice@example.com)"
approve "$ACCESS" "{\"user_code\":\"$USER_CODE\",\"device_name\":\"Alice TV\"}"
poll
```

Expect: `{"status":"approved"}  HTTP 200`, then `HTTP 200 tokens received`.

```bash
python3 -c "import json;d=json.load(open('/tmp/device-tokens.json'));print(sorted(d))"
jwt "$(python3 -c "import json;print(json.load(open('/tmp/device-tokens.json'))['access_token'])")"
```

Expect: keys `access_token`, `expires_in`, `id_token`, `refresh_token`, `token_type`. The access token has `client_id` equal to
`$DEVICE_CLIENT`, and `sub` equal to Alice's `sub`.

Use the code again, then refresh the tokens directly with Cognito.

```bash
poll
aws cognito-idp initiate-auth --region $REGION --client-id $DEVICE_CLIENT --auth-flow REFRESH_TOKEN_AUTH --auth-parameters "REFRESH_TOKEN=$(python3 -c "import json;print(json.load(open('/tmp/device-tokens.json'))['refresh_token'])")" --query 'AuthenticationResult.TokenType' --output text
```

Expect: `HTTP 400 invalid_grant` for the reused code, then `Bearer` for the refresh.

### 4.2 The code is bound to the approving user

Alice approves. Before the device collects the tokens, Bob tries to use the code directly with Cognito.

```bash
new_code tv-b
read ACCESS IDTOKEN <<< "$(native_login alice@example.com)"
approve "$ACCESS" "{\"user_code\":\"$USER_CODE\"}"
S=$(aws cognito-idp initiate-auth --region $REGION --client-id $DEVICE_CLIENT --auth-flow CUSTOM_AUTH --auth-parameters USERNAME=bob@example.com --query Session --output text)
aws cognito-idp respond-to-auth-challenge --region $REGION --client-id $DEVICE_CLIENT --challenge-name CUSTOM_CHALLENGE --session "$S" --challenge-responses "USERNAME=bob@example.com,ANSWER=$DEVICE_CODE" --client-metadata authType=DEVICE_AUTH
poll
```

Expect: the Cognito call fails with `NotAuthorizedException`. The failed attempt does not spend the code, so `poll` still returns `HTTP 200 tokens received`.

### 4.3 Concurrent polls

```bash
new_code tv-c
read ACCESS IDTOKEN <<< "$(native_login alice@example.com)"
approve "$ACCESS" "{\"user_code\":\"$USER_CODE\"}"
for i in 1 2 3; do curl -s -o /dev/null -w '%{http_code}\n' -X POST "$API_URL/device/token" --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" --data-urlencode "device_code=$DEVICE_CODE" --data-urlencode "client_id=$DEVICE_CLIENT" & done; wait
```

Expect: exactly one `200` and two `400`, in any order. Lines such as `[1] 12345` are zsh job messages and can be ignored. Then `table` shows the record as `REDEEMED`.

### 4.4 Deny, replacement, wrong client, expiry

```bash
new_code tv-d
read ACCESS IDTOKEN <<< "$(native_login alice@example.com)"
deny "$ACCESS" "$USER_CODE"
poll
```

Expect: `{"status":"denied"}  HTTP 200`, then `HTTP 400 access_denied`.

```bash
new_code tv-e
FIRST=$DEVICE_CODE
new_code tv-e
poll "$FIRST"
poll
```

Expect: `HTTP 400 expired_token` for the first code, `HTTP 400 authorization_pending` for the second.

```bash
curl -s -X POST "$API_URL/device/code" --data-urlencode "client_id=notaclient" -w '  HTTP %{http_code}\n'
```

Expect: `{"error":"invalid_client",...}  HTTP 401`.

```bash
new_code tv-f
sleep 310
read ACCESS IDTOKEN <<< "$(native_login alice@example.com)"
approve "$ACCESS" "{\"user_code\":\"$USER_CODE\"}"
poll
```

Expect: `invalid_user_code  HTTP 404`, then `HTTP 400 expired_token`. This takes five minutes. To shorten it, deploy once with
`DeviceCodeTtlSeconds=60` and sleep 70.

### 4.5 Token types and input rules

```bash
new_code tv-g
approve "$IDTOKEN" "{\"user_code\":\"$USER_CODE\"}"
approve "$(python3 -c "import json;print(json.load(open('/tmp/device-tokens.json'))['access_token'])")" "{\"user_code\":\"$USER_CODE\"}"
approve "not-a-token" "{\"user_code\":\"$USER_CODE\"}"
approve "$ACCESS" "{\"user_code\":\"$USER_CODE\",\"authorization_code\":\"abc\",\"code_verifier\":\"$(printf 'a%.0s' {1..43})\"}"
approve "$ACCESS" '{"user_code":"ZZZZ-ZZZZ"}'
```

Expect, in order:

| Call | Result |
| --- | --- |
| ID token | `HTTP 401` with `{"error":"unauthorized"}` from the API |
| Device client access token | `HTTP 401` from API Gateway (`{"message":"Unauthorized"}`), because the audience is the phone client only |
| Garbage token | `HTTP 401` from API Gateway |
| Native user with an authorization code | `HTTP 400 invalid_request` |
| Unknown user code | `HTTP 404 invalid_user_code` |

### 4.6 Nothing secret at rest

```bash
table
aws dynamodb scan --region $REGION --table-name $TABLE --output json | grep -c "$DEVICE_CODE"
```

Expect: keys like `CODE#<64 hex characters>`, and `0` matches for the device code.

## 5. Federated setup

A second Cognito user pool plays the part of an external OIDC provider.

First check that the stack's user pool has no domain. A pool can have only one, and the stack adds one when you turn federation on.
If you created a domain in the console, delete it, or the deploy fails with `Invalid request provided: AWS::Cognito::UserPoolDomain`.

```bash
aws cognito-idp describe-user-pool --region $REGION --user-pool-id $POOL --query UserPool.Domain --output text
```

Expect: `None`. If it prints a name, delete that domain and wait a minute.

```bash
aws cognito-idp delete-user-pool-domain --region $REGION --user-pool-id $POOL --domain NAME-FROM-ABOVE
```

Pick two prefixes that no one else uses in this Region.

```bash
export MAIN_PREFIX=devauth-main-$RANDOM
export IDP_PREFIX=devauth-idp-$RANDOM
export IDP_NAME=TestOIDC
export FED_PW="$(openssl rand -base64 18)Aa1!"
( umask 077; printf '%s\n' "$FED_PW" > ~/cognito-device-auth-test-fed-password.txt )
```

Create the provider pool, with the classic hosted sign-in page and one app client that Cognito can use as an OIDC client.

```bash
export IDP_POOL=$(aws cognito-idp create-user-pool --region $REGION --pool-name devauth-test-idp --username-attributes email --auto-verified-attributes email --query UserPool.Id --output text)
aws cognito-idp create-user-pool-domain --region $REGION --user-pool-id $IDP_POOL --domain $IDP_PREFIX --managed-login-version 1
read IDP_CLIENT IDP_SECRET <<< "$(aws cognito-idp create-user-pool-client --region $REGION --user-pool-id $IDP_POOL --client-name main-pool --generate-secret --allowed-o-auth-flows code --allowed-o-auth-flows-user-pool-client --allowed-o-auth-scopes openid email --supported-identity-providers COGNITO --callback-urls "https://$MAIN_PREFIX.auth.$REGION.amazoncognito.com/oauth2/idpresponse" --query 'UserPoolClient.[ClientId,ClientSecret]' --output text)"
for u in fed-a@idp.example.org fed-b@idp.example.org; do aws cognito-idp admin-create-user --region $REGION --user-pool-id $IDP_POOL --username $u --user-attributes Name=email,Value=$u Name=email_verified,Value=true --message-action SUPPRESS --query User.Username --output text; aws cognito-idp admin-set-user-password --region $REGION --user-pool-id $IDP_POOL --username $u --password "$FED_PW" --permanent; done
```

Expect: the domain call prints a result without errors, and two usernames. The federated users use different email addresses from the
native users on purpose, because the main pool uses email as the sign-in name.

Register that pool as an OIDC provider in the stack's user pool.

```bash
aws cognito-idp create-identity-provider --region $REGION --user-pool-id $POOL --provider-name $IDP_NAME --provider-type OIDC --provider-details "{\"client_id\":\"$IDP_CLIENT\",\"client_secret\":\"$IDP_SECRET\",\"attributes_request_method\":\"GET\",\"oidc_issuer\":\"https://cognito-idp.$REGION.amazonaws.com/$IDP_POOL\",\"authorize_scopes\":\"openid email\"}" --attribute-mapping email=email --query IdentityProvider.ProviderName --output text
```

Expect: `TestOIDC`. Cognito reads the provider's discovery document here, so a wrong issuer fails now.

Turn federation on in the stack. The domain prefix must be the one you already used for the callback URL.

```bash
sam deploy --config-env dev --parameter-overrides "Environment=dev VerificationUri=$VERIFICATION_URI FederatedIdentityProviders=$IDP_NAME CognitoDomainPrefix=$MAIN_PREFIX FederatedRedirectUri=http://localhost:8080/callback PhoneCallbackUrls=http://localhost:8080/signin LogRetentionDays=7"
export COGNITO_DOMAIN=$(stack_out CognitoDomain)
echo $COGNITO_DOMAIN
```

Expect: the stack updates and `COGNITO_DOMAIN` is `https://<MAIN_PREFIX>.auth.<region>.amazoncognito.com`.

Run `source scripts/e2e-env.zsh` in any other terminal you use, to pick up `COGNITO_DOMAIN`. Keep `IDP_POOL`, `IDP_PREFIX` and `MAIN_PREFIX`
from this step for the clean-up in step 8.

## 6. Federated happy path

Use a normal browser window for federated user A. Browsers show a connection error when Cognito redirects to
`http://localhost:8080/...`, which is expected. The authorization code is in the address bar.

### 6.1 Sign in to the "phone app" as federated user A

```bash
read PHONE_V PHONE_C <<< "$(pkce)"
echo "$COGNITO_DOMAIN/oauth2/authorize?response_type=code&client_id=$PHONE_CLIENT&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fsignin&identity_provider=$IDP_NAME&scope=openid&code_challenge=$PHONE_C&code_challenge_method=S256&state=p1"
```

Open the printed URL, sign in as `fed-a@idp.example.org` with `$FED_PW` (`echo $FED_PW`), and copy `code=...` from the address bar of the failed
`localhost:8080/signin` page. Exchange it within five minutes.

```bash
export PHONE_CODE=paste-the-code-here
curl -s -X POST "$COGNITO_DOMAIN/oauth2/token" -H 'Content-Type: application/x-www-form-urlencoded' -d "grant_type=authorization_code" -d "client_id=$PHONE_CLIENT" -d "code=$PHONE_CODE" --data-urlencode "redirect_uri=http://localhost:8080/signin" -d "code_verifier=$PHONE_V" > /tmp/phone-fed.json
export FED_ACCESS=$(jget access_token < /tmp/phone-fed.json)
jwt "$FED_ACCESS"
```

Expect in the claims: `token_use` is `access`, `username` starts with `TestOIDC_`, and `cognito:groups` contains `<POOL>_TestOIDC`.
If the groups claim is missing, the API treats the user as native and the next steps fail. Stop here and report it.

### 6.2 Request a code on the device

```bash
new_code tv-fed
poll
```

Expect: `user_code=...` printed, then `HTTP 400 authorization_pending`.

### 6.3 Get an authorization code for the device client

Use the same browser window, so the existing sign-in sessions are reused and the redirect is usually silent.

```bash
read DEV_V DEV_C <<< "$(pkce)"
echo "$COGNITO_DOMAIN/oauth2/authorize?response_type=code&client_id=$DEVICE_CLIENT&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&identity_provider=$IDP_NAME&scope=openid+aws.cognito.signin.user.admin&code_challenge=$DEV_C&code_challenge_method=S256&state=d1"
```

Open the URL and copy `code=...` from the address bar of the failed `localhost:8080/callback` page. If the provider asks for a sign-in, use user A again.

### 6.4 Approve with the code, then collect the tokens

Approve within five minutes of getting the code.

```bash
export DEV_CODE=paste-the-code-here
approve "$FED_ACCESS" "{\"user_code\":\"$USER_CODE\",\"authorization_code\":\"$DEV_CODE\",\"code_verifier\":\"$DEV_V\"}"
table
```

Expect: `{"status":"approved"}  HTTP 200`. In the table, the record shows `status=APPROVED`, `auth=FEDERATED` and `sealed=1`.

```bash
fn_logs DeviceAuthorizeFunction 5m
```

Expect a line `Device authorization approved` with `"authMethod":"FEDERATED"`.

```bash
poll
table
```

Expect: `HTTP 200 tokens received`. The record is now `REDEEMED` and `sealed` is empty.

```bash
jwt "$(python3 -c "import json;print(json.load(open('/tmp/device-tokens.json'))['access_token'])")"
```

Expect: `client_id` equals `$DEVICE_CLIENT`, `username` starts with `TestOIDC_`, and `sub` equals the `sub` of `$FED_ACCESS`.

Refresh them, then try the code again.

```bash
aws cognito-idp initiate-auth --region $REGION --client-id $DEVICE_CLIENT --auth-flow REFRESH_TOKEN_AUTH --auth-parameters "REFRESH_TOKEN=$(python3 -c "import json;print(json.load(open('/tmp/device-tokens.json'))['refresh_token'])")" --query 'AuthenticationResult.TokenType' --output text
poll
```

Expect: `Bearer`, then `HTTP 400 invalid_grant`.

If the approval fails with `KMS` in the logs, the `TokenKey` policy is wrong. If `poll` fails with a KMS error, check
`fn_logs DeviceTokenFunction`.

## 7. Federated checks

### 7.1 Missing authorization code

```bash
new_code tv-fed2
approve "$FED_ACCESS" "{\"user_code\":\"$USER_CODE\"}"
```

Expect: `HTTP 400 invalid_request`, "Federated users must send authorization_code and code_verifier".

### 7.2 An authorization code that belongs to another user

Use a private browser window for federated user B, so that user A's session is not reused. Repeat step 6.3 with the new
`DEV_C`, and sign in as `fed-b@idp.example.org`. Then approve with user A's access token.

```bash
read DEV_V DEV_C <<< "$(pkce)"
echo "$COGNITO_DOMAIN/oauth2/authorize?response_type=code&client_id=$DEVICE_CLIENT&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&identity_provider=$IDP_NAME&scope=openid+aws.cognito.signin.user.admin&code_challenge=$DEV_C&code_challenge_method=S256&state=d2"
```

```bash
export DEV_CODE_B=paste-the-code-here
approve "$FED_ACCESS" "{\"user_code\":\"$USER_CODE\",\"authorization_code\":\"$DEV_CODE_B\",\"code_verifier\":\"$DEV_V\"}"
table
fn_logs DeviceAuthorizeFunction 5m
```

Expect: `HTTP 403` with `access_denied`. The record is still `PENDING`, so `poll` returns `authorization_pending`. The log shows
"Authorization code belongs to a different user than the approver".

### 7.3 Replayed authorization code

Approve once with a fresh code as in step 6.4, then send the same `authorization_code` again for a new device code.

Expect: `HTTP 400 invalid_request`, because Cognito accepts an authorization code once.

### 7.4 Concurrent polls

Repeat step 6.4 for a new device, then run the three parallel polls from step 4.3.

Expect: one `200` and two `400`.

### 7.5 Native user in a pool that has federation on

Repeat steps 3 and 4.1 for Alice.

Expect: unchanged behavior, and `authMethod: NATIVE` in the logs.

### 7.6 KMS access (optional)

In CloudTrail, look up `GenerateDataKey` and `Decrypt` for the token key.

```bash
aws cloudtrail lookup-events --region $REGION --lookup-attributes AttributeKey=EventSource,AttributeValue=kms.amazonaws.com --max-results 20 --query 'Events[].[EventName,Username]' --output text
```

Expect: `GenerateDataKey` by the authorize role and `Decrypt` by the token role. Events can take several minutes to appear.

## 8. Clean up

```bash
sam delete --stack-name $STACK --region $REGION --no-prompts
aws cognito-idp delete-user-pool-domain --region $REGION --user-pool-id $IDP_POOL --domain $IDP_PREFIX
aws cognito-idp delete-user-pool --region $REGION --user-pool-id $IDP_POOL
rm -f /tmp/poll.json /tmp/device-tokens.json /tmp/phone-fed.json
```

The two KMS keys go into a deletion waiting period of up to 30 days, and stay billable until they are deleted.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `redirect_mismatch` at `/oauth2/authorize` | The `redirect_uri` is not in the client's callback URLs. Use the values you passed to `sam deploy` |
| `invalid_grant` from `/oauth2/token` | The code is older than five minutes, was used already, or the `code_verifier` does not match the challenge |
| Federated user approval returns `invalid_request` "cannot approve devices on this deployment" | Federation parameters were not applied. Check `COGNITO_DOMAIN` in the authorize function's configuration |
| Federated user is treated as native (`authMethod: NATIVE`) | The access token has no `<POOL>_<IdP>` group. Decode it with `jwt` and look at `cognito:groups` |
| `401` from `/device/authorize` with a valid token | The token is an ID token, or was issued to another app client. Use the phone client's access token |
| Provider sign-in fails with `invalid_request` or an email conflict | A federated user and a native user share an email address. Use different addresses |
| `UnexpectedLambdaException` from Cognito | A trigger threw an error. Check `fn_logs` for the three trigger functions |
| `NotAuthorizedException: Incorrect username or password` from `initiate-auth` with `CUSTOM_AUTH`, and the Define and Create logs show only START and END | The Create trigger returned empty `publicChallengeParameters`. Cognito requires at least one entry. The trigger now returns `answerType` |
| Deploy fails on `UserPoolDomain` with `Invalid request provided` | The pool already has a domain. In CloudTrail, `CreateUserPoolDomain` shows "User pool already has a domain configured". Delete the old domain, as in step 5 |
| `code_challenge=` is empty in the authorize URL | `pkce` is not defined in this terminal. Run `source scripts/e2e-env.zsh` |
| `command not found: native_login` or `approve` | Same cause. Run `source scripts/e2e-env.zsh` |
