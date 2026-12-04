# OAuth 2.0 Device Authorization Grant with Amazon Cognito

> **Important**: This project is sample code for demonstration and education. It is not production-ready.
> Before you use it in production, review [SECURITY.md](SECURITY.md), apply the production hardening
> recommendations, and run your own security testing. The `prod` profile in `samconfig.yaml` only turns on
> deletion protection and point-in-time recovery; it does not make the sample production-ready.

Sign in users on devices that have no keyboard or browser, such as TVs, set-top boxes, vehicle head units, consoles and CLI tools. The device shows a short code or QR code. The user approves it on a phone where they are already signed in. The device then receives the user's Cognito tokens.

Amazon Cognito does not implement the device authorization grant ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)). This project adds it, so the tokens are normal Cognito tokens from your user pool, issued to a dedicated device app client.

It supports two kinds of users, and the API picks the path from the approver's token:

| User type | Who | How the device gets tokens |
| --- | --- | --- |
| **Native** | Local Cognito users (email and password, passkeys, and so on) | Cognito custom authentication (`CUSTOM_AUTH`) when the device polls |
| **Federated** | Users who sign in through a SAML, OIDC or social provider and are **not linked** to a local user | The approving app gets an authorization code for the device client. The API exchanges it at approval and hands the sealed tokens to the device |

Federated users need their own path because Cognito [can't sign them in with `AdminInitiateAuth`](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-identity-federation.html), so custom authentication is not available to them.

The sample runs on Amazon API Gateway (an HTTP API), AWS Lambda, Amazon DynamoDB, AWS Key Management Service (AWS KMS) and Amazon CloudWatch Logs, and is deployed with the AWS Serverless Application Model (AWS SAM).

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant D as Device
    participant API as API Gateway + Lambda
    participant DB as DynamoDB
    participant U as User's app (signed in)
    participant C as Amazon Cognito

    D->>API: POST /device/code (client_id, device_id)
    API->>DB: Store hash(device_code), user_code, status PENDING
    API-->>D: device_code, user_code, verification_uri_complete, interval
    D->>D: Show user_code / QR code

    loop every interval seconds
        D->>API: POST /device/token (device_code)
        API-->>D: 400 authorization_pending
    end

    U->>API: POST /device/authorize (user_code) + access token
    API->>DB: PENDING to APPROVED, record approving user

    D->>API: POST /device/token (device_code)
    API->>C: AdminInitiateAuth (CUSTOM_AUTH)
    C-->>API: CUSTOM_CHALLENGE
    API->>C: AdminRespondToAuthChallenge (answer = device_code)
    C->>DB: VerifyAuthChallengeResponse trigger: APPROVED to REDEEMED (conditional write)
    C-->>API: access, ID and refresh tokens
    API-->>D: 200 tokens
```

That diagram is the **native** path. The **federated** path differs from step 6 onward:

```mermaid
sequenceDiagram
    autonumber
    participant D as Device
    participant API as API Gateway + Lambda
    participant DB as DynamoDB
    participant U as User's app (signed in through an IdP)
    participant C as Amazon Cognito
    participant K as AWS KMS

    D->>API: POST /device/code, then polls /device/token
    U->>C: /oauth2/authorize (client_id = device client, identity_provider, PKCE)
    C-->>U: authorization code (single sign-on, usually no prompt)
    U->>API: POST /device/authorize (user_code, authorization_code, code_verifier) + access token
    API->>C: /oauth2/token (exchange code for device-client tokens)
    API->>API: Check ID token sub = approver, aud = device client
    API->>K: GenerateDataKey (encryption context = record key)
    API->>DB: PENDING to APPROVED, store sealed tokens
    D->>API: POST /device/token (device_code)
    API->>DB: APPROVED to REDEEMED, remove sealed tokens (conditional write)
    API->>K: Decrypt data key
    API-->>D: 200 tokens
```

The pieces:

| Piece | Purpose |
| --- | --- |
| `POST /device/code` | Device requests a device code and a user code. |
| `POST /device/token` | Device polls. Returns `authorization_pending`, `slow_down`, `access_denied`, `expired_token`, or tokens. |
| `POST /device/authorize`, `POST /device/deny` | The signed-in user approves or rejects. Protected by a Cognito JWT authorizer. |
| Cognito Define, Create, Verify triggers | Turn an approved device code into a normal Cognito sign-in. Verify redeems the code with one conditional write, so a code yields tokens once. |
| DynamoDB table | Pending requests. Keyed by SHA-256 of the device code, with TTL cleanup. |
| Cognito domain (federated only) | Hosts `/oauth2/authorize`, `/oauth2/token` and `/oauth2/revoke`. |
| KMS key `EnvKey` | Encrypts the environment variables of every Lambda function. Usable only through Lambda. |
| KMS key `TokenKey` (federated only) | Encrypts federated tokens between approval and collection, with a new data key per request. Only the authorize and token functions can use it. |

## Repository layout

```
template.yaml            SAM template: user pool, two app clients, table, 7 Lambda functions, HTTP API,
                         a KMS key for environment variables, and (with federation) a Cognito
                         domain and a token KMS key
samconfig.yaml           dev and prod deploy settings
openapi/device-auth.yaml API contract
src/
  handlers/              Lambda entry points (4 API handlers, 3 Cognito triggers)
  services/              Device flow logic, native (CUSTOM_AUTH) and federated (code exchange) token
                         paths, user-type detection, KMS token vault
  store/                 DynamoDB access behind an interface
  hooks.ts               Extension points for your own rules
test/                    Unit tests (jest). A fake Cognito runs the real trigger handlers
scripts/device-client.ts Reference device that you can run against a deployed stack
docs/security.md         Design decisions, threat notes and limits
```

## Prerequisites

- An AWS account and credentials that can create the resources in `template.yaml`. Use a non-production account first.
- [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html) and Node.js 20 or later.
- An HTTPS page or app link for `VerificationUri`. It is where the user checks the code. This project does not include that page. See [Build the verification page](#build-the-verification-page).

## Deploy

```bash
npm ci
npm test
npm run lint            # sam validate --lint

# Edit VerificationUri in samconfig.yaml first.
npm run build           # sam build
sam deploy --config-env dev
```

Run the build through npm. `sam build` installs only production dependencies in its build folder, so it can't see the esbuild in `devDependencies`. It finds esbuild on the PATH, and `npm run` adds `node_modules/.bin` to the PATH. To run `sam build` directly, install the same esbuild version that `package-lock.json` pins, globally: `npm install -g esbuild@0.25.12`.

`npm run build` bundles each handler with esbuild. The stack outputs `ApiUrl`, `UserPoolId`, `DeviceClientId` and `PhoneClientId`.

## Try it

The dev stack lets the phone client sign in with `ADMIN_USER_PASSWORD_AUTH`, so you can test without a mobile app. This flow is not enabled in prod.

```bash
export API_URL=<ApiUrl>  POOL=<UserPoolId>  DEVICE_CLIENT=<DeviceClientId>  PHONE_CLIENT=<PhoneClientId>

# 1. Create a test user
aws cognito-idp admin-create-user --user-pool-id $POOL --username alice@example.com \
  --user-attributes Name=email,Value=alice@example.com Name=email_verified,Value=true --message-action SUPPRESS
aws cognito-idp admin-set-user-password --user-pool-id $POOL --username alice@example.com \
  --password '<a strong password>' --permanent

# 2. Start the device. It prints a user code and waits.
API_URL=$API_URL DEVICE_CLIENT_ID=$DEVICE_CLIENT npm run device:simulate

# 3. In a second terminal, sign in as the user and approve the code
ACCESS_TOKEN=$(aws cognito-idp admin-initiate-auth --user-pool-id $POOL --client-id $PHONE_CLIENT \
  --auth-flow ADMIN_USER_PASSWORD_AUTH --auth-parameters USERNAME=alice@example.com,PASSWORD='<password>' \
  --query AuthenticationResult.AccessToken --output text)

curl -s -X POST "$API_URL/device/authorize" -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"user_code":"<code from step 2>"}'
```

The device in step 2 then prints that it signed in. Run it with a second user to see that tokens belong to the approving user.

The device refreshes tokens directly with Cognito, using the device client ID (a public client, no secret):

```bash
aws cognito-idp initiate-auth --client-id $DEVICE_CLIENT --auth-flow REFRESH_TOKEN_AUTH \
  --auth-parameters REFRESH_TOKEN=<refresh_token>
```

## API

Full contract in [`openapi/device-auth.yaml`](openapi/device-auth.yaml). Device endpoints accept `application/x-www-form-urlencoded` (as RFC 8628 clients send) or JSON.

| Endpoint | Auth | Request fields | Success response |
| --- | --- | --- | --- |
| `POST /device/code` | none | `client_id`, optional `device_id`, `device_name` | `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in`, `interval` |
| `POST /device/token` | none | `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`, `client_id` | `access_token`, `id_token`, `refresh_token`, `token_type`, `expires_in` |
| `POST /device/authorize` | Cognito access token | `user_code`, optional `device_name`. Federated users also send `authorization_code` and `code_verifier` | `{"status":"approved"}` |
| `POST /device/deny` | Cognito access token | `user_code` | `{"status":"denied"}` |

Errors use `{"error": "...", "error_description": "..."}`. Polling errors return HTTP 400 as RFC 8628 section 3.5 specifies.

`device_id` is optional. When a device sends it, a new code replaces the device's previous code and the previous code returns `expired_token`. This keeps one active code per device, for example after a reboot.

## Configuration

Set these as SAM parameters (`samconfig.yaml` or `--parameter-overrides`).

| Parameter | Default | Meaning |
| --- | --- | --- |
| `Environment` | `dev` | `prod` enables deletion protection, point-in-time recovery, and removes the admin password flow. |
| `VerificationUri` | none (required) | HTTPS page or app link shown to the user. |
| `DeviceCodeTtlSeconds` | `300` | Lifetime of a code (60 to 1800). |
| `PollIntervalSeconds` | `5` | Minimum seconds between polls. Faster polling gets `slow_down` and the interval grows by 5 seconds. |
| `CleanupTtlSeconds` | `86400` | How long finished records stay before DynamoDB TTL removes them. |
| `DeviceAccessTokenMinutes`, `DeviceRefreshTokenDays` | `60`, `30` | Token lifetimes on the device client. |
| `ApiRateLimit`, `ApiBurstLimit` | `50`, `100` | Throttle for all routes. |
| `AuthorizeRateLimit`, `AuthorizeBurstLimit` | `10`, `20` | Stricter throttle for approve and deny. This limits guessing of user codes. |
| `LogRetentionDays` | `30` | CloudWatch Logs retention. |
| `FederatedIdentityProviders` | empty | Comma-separated names of IdPs in the user pool. Setting it turns on the federated path. |
| `CognitoDomainPrefix` | empty | Prefix of the Cognito domain. Required with federation. |
| `FederatedRedirectUri` | empty | Redirect URI on the device client that the app uses to get the device authorization code, for example `myapp://device-pair`. Required with federation. |
| `PhoneCallbackUrls` | empty | Sign-in callback URLs of the phone client, so federated users can sign in to the app. Required with federation. |

## Enable federated users

Federated users are off by default. Turning them on takes two deployments, because the app clients can only list identity providers that already exist in the user pool.

1. Deploy the stack once without federation, as in [Deploy](#deploy).
2. Add your identity providers to the user pool in the Cognito console, or with `aws cognito-idp create-identity-provider`. Note their names, for example `Google` or `CorpSAML`.
3. Redeploy with the federation parameters:
   ```bash
   sam deploy --config-env dev --parameter-overrides \
     Environment=dev VerificationUri=https://example.com/device \
     FederatedIdentityProviders=Google CognitoDomainPrefix=my-device-auth \
     FederatedRedirectUri=myapp://device-pair PhoneCallbackUrls=myapp://signin
   ```
   This creates the Cognito domain and the token KMS key, and enables OAuth on both app clients. The stack outputs `CognitoDomain`.

### What the approving app does for a federated user

The app decides which path to use the same way the API does. If the user's access token has a `cognito:groups` entry that starts with `<UserPoolId>_`, the user is federated, and the rest of that group name is the IdP name.

1. Generate a PKCE verifier and challenge ([RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)):
   ```ts
   const verifier = crypto.randomBytes(32).toString('base64url');
   const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
   ```
2. Open the authorize endpoint for the **device** client, in the same browser session the user signed in with:
   ```
   <CognitoDomain>/oauth2/authorize?response_type=code
     &client_id=<DeviceClientId>
     &redirect_uri=myapp://device-pair
     &identity_provider=Google
     &scope=openid+aws.cognito.signin.user.admin
     &code_challenge=<challenge>&code_challenge_method=S256
     &state=<random>
   ```
   The user already has an IdP session, so this usually returns without a prompt. Check `state` on return.
3. Send the code with the approval:
   ```bash
   curl -X POST "$API_URL/device/authorize" -H "Authorization: Bearer $ACCESS_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"user_code":"WDJB-MJHT","authorization_code":"<code>","code_verifier":"<verifier>"}'
   ```

The API exchanges the code right away and checks that the ID token belongs to the approver (`sub`) and to the device client (`aud`). It returns `403 access_denied` and revokes the tokens if the code belongs to someone else. The device needs no change: it polls exactly as before.

## Build the verification page

`verification_uri_complete` points to a page you own, for example `https://example.com/device?user_code=WDJB-MJHT`. A typical page does this:

1. Signs the user in (hosted UI, Amplify, or your own app) and gets an access token from the **phone client**.
2. Shows the code from the query string and the device name, and asks the user to confirm that it matches the screen of the device.
3. Calls `POST /device/authorize` with the access token. A "This is not me" button calls `POST /device/deny`.

For a mobile app, make the URL a universal link or app link so that scanning the QR code opens the app.

## Extending the pattern

Business rules that do not belong in a generic pattern go in hooks (`src/hooks.ts`), registered in `src/container.ts`. Each hook receives `authMethod` (`NATIVE` or `FEDERATED`).

`beforeTokenIssue` always runs before tokens are minted, which happens at a different time for each user type:

| User type | When `beforeTokenIssue` runs | Who sees a refusal |
| --- | --- | --- |
| Native | When the device polls after approval | The device |
| Federated | During approval, before the code is exchanged | The approving user. The request stays pending |

```ts
// src/container.ts
const hooks: DeviceAuthHooks = {
  // Refuse before tokens are minted, so a refused device does not consume its code.
  async beforeTokenIssue({ userId }) {
    if ((await countActiveDevices(userId)) >= 10) {
      throw new ApiError(409, 'access_denied', 'Device limit reached');
    }
  },
  // Best effort: errors are logged, because the code is already redeemed.
  async onTokensIssued({ userId, deviceId, deviceName }, tokens) {
    await saveDeviceSession(userId, deviceId, deviceName, tokens.refreshToken);
  },
};
```

If the user pool is in another AWS account, build the `CognitoIdentityProviderClient` in `container.ts` with credentials from `sts:AssumeRole`, and deploy the triggers and table in the pool's account. `CognitoTokenService` accepts any client.

## Testing

```bash
npm test                # 196 unit tests
npm run test:coverage
npm run typecheck
npm run lint            # SAM template lint
```

The tests cover both user types in the service flow, the DynamoDB conditions, the HTTP layer, the KMS envelope encryption, the Cognito OAuth calls, and the three Cognito triggers. A `FakeCognito` helper calls the real trigger handlers in Cognito's order and passes `ClientMetadata` only where the Cognito documentation says it does.

The DynamoDB store is tested against a mocked client, which checks the exact conditions and transactions but not DynamoDB behavior. Run the steps in [Try it](#try-it) after the first deploy to check the Cognito and DynamoDB behavior end to end.

For a full test against a deployed stack, including federated users, follow [docs/e2e-testing.md](docs/e2e-testing.md).

## Clean up

```bash
sam delete --stack-name cognito-device-auth-dev
```

A `prod` stack has deletion protection on the user pool and table. Turn it off first by redeploying with `Environment=dev`, or in the console.

## Limits

- Self sign-up is off (`AllowAdminCreateUserOnly: true`). Create users with `admin-create-user`, as the test guide does. If you turn sign-up on, anyone can get a phone-client token and call `/device/authorize` and `/device/deny`. See [SECURITY.md](SECURITY.md).
- Federated users must belong to an IdP group named `<UserPoolId>_<IdP>`, which Cognito creates for unlinked federated users. Linked users are not added to that group, so a federated user linked to a local user takes the native path. Don't create your own groups with this prefix.
- Federated approval needs the approving app to run a browser-based authorize request for the device client. The device code flow itself is unchanged.
- Tokens contain only the scope `aws.cognito.signin.user.admin`, as for any sign-in through the Cognito API. To add custom scopes, use a pre token generation trigger, which needs the Essentials or Plus feature plan.
- The device client is a public client, so devices can refresh without a secret. See [docs/security.md](docs/security.md) for what that means and how to harden it.
- The user pool has one custom authentication flow. If you add others, read [docs/security.md](docs/security.md) first.

## Related

- [RFC 8628: OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)
- [Custom authentication challenge Lambda triggers](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-challenge.html)
- [Cognito authentication flows](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html)
- [HTTP API JWT authorizers](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-jwt-authorizer.html)
