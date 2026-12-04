# Environment and helpers for docs/e2e-testing.md.
#
#   source scripts/e2e-env.zsh
#
# Run it in every new terminal. It reads the stack outputs, so no IDs are hard-coded here.
# Override REGION, STACK or IDP_NAME by exporting them before you source this file.

export REGION=${REGION:-us-east-1}
export STACK=${STACK:-cognito-device-auth-dev}
export IDP_NAME=${IDP_NAME:-TestOIDC}
export AWS_PAGER=""

stack_out() { aws cloudformation describe-stacks --region $REGION --stack-name $STACK --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
jget() { python3 -c "import sys,json;print(json.load(sys.stdin)['$1'])"; }
jwt() { python3 -c "import sys,json,base64;p=sys.argv[1].split('.')[1];p+='='*(-len(p)%4);print(json.dumps(json.loads(base64.urlsafe_b64decode(p)),indent=2))" "$1"; }
pkce() { local v c; v=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64); c=$(printf %s "$v" | openssl dgst -binary -sha256 | openssl base64 -A | tr '+/' '-_' | tr -d '='); echo "$v $c"; }
new_code() { local r; r=$(curl -s -X POST "$API_URL/device/code" --data-urlencode "client_id=$DEVICE_CLIENT" --data-urlencode "device_id=$1" --data-urlencode "device_name=Test $1"); DEVICE_CODE=$(echo "$r" | jget device_code); USER_CODE=$(echo "$r" | jget user_code); echo "user_code=$USER_CODE"; }
poll() { local c; c=$(curl -s -o /tmp/poll.json -w '%{http_code}' -X POST "$API_URL/device/token" --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" --data-urlencode "device_code=${1:-$DEVICE_CODE}" --data-urlencode "client_id=$DEVICE_CLIENT"); [ "$c" = 200 ] && cp /tmp/poll.json /tmp/device-tokens.json; echo "HTTP $c $(python3 -c "import json;d=json.load(open('/tmp/poll.json'));print(d.get('error') or 'tokens received')")"; }
approve() { curl -s -X POST "$API_URL/device/authorize" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d "$2" -w '  HTTP %{http_code}\n'; }
deny() { curl -s -X POST "$API_URL/device/deny" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d "{\"user_code\":\"$2\"}" -w '  HTTP %{http_code}\n'; }
native_login() { aws cognito-idp admin-initiate-auth --region $REGION --user-pool-id $POOL --client-id $PHONE_CLIENT --auth-flow ADMIN_USER_PASSWORD_AUTH --auth-parameters "{\"USERNAME\":\"$1\",\"PASSWORD\":\"$PW\"}" --query 'AuthenticationResult.[AccessToken,IdToken]' --output text; }
fn_logs() { local f g; f=$(aws cloudformation describe-stack-resource --region $REGION --stack-name $STACK --logical-resource-id "$1" --query StackResourceDetail.PhysicalResourceId --output text); g=$(aws lambda get-function-configuration --region $REGION --function-name "$f" --query LoggingConfig.LogGroup --output text); aws logs tail "$g" --region $REGION --since "${2:-10m}"; }
table() { aws dynamodb scan --region $REGION --table-name $TABLE --query 'Items[].{pk:pk.S,status:status.S,auth:authMethod.S,sealed:sealedTokens.M.version.N,device:deviceId.S}' --output table; }
authorize_url() { echo "$COGNITO_DOMAIN/oauth2/authorize?response_type=code&client_id=$1&redirect_uri=$2&identity_provider=$IDP_NAME&scope=$3&code_challenge=$4&code_challenge_method=S256&state=$5"; }

export API_URL=$(stack_out ApiUrl)
export POOL=$(stack_out UserPoolId)
export DEVICE_CLIENT=$(stack_out DeviceClientId)
export PHONE_CLIENT=$(stack_out PhoneClientId)
export TABLE=$(stack_out TableName)
export COGNITO_DOMAIN=$(stack_out CognitoDomain)
[ -z "$COGNITO_DOMAIN" ] || [ "$COGNITO_DOMAIN" = "None" ] && unset COGNITO_DOMAIN

PW_FILE=~/cognito-device-auth-test-password.txt
[ -z "$PW" ] && [ -f $PW_FILE ] && export PW="$(cat $PW_FILE)"
FED_PW_FILE=~/cognito-device-auth-test-fed-password.txt
[ -z "$FED_PW" ] && [ -f $FED_PW_FILE ] && export FED_PW="$(cat $FED_PW_FILE)"

echo "REGION=$REGION STACK=$STACK"
echo "API_URL=$API_URL"
echo "POOL=$POOL DEVICE_CLIENT=$DEVICE_CLIENT PHONE_CLIENT=$PHONE_CLIENT"
echo "TABLE=$TABLE"
echo "COGNITO_DOMAIN=${COGNITO_DOMAIN:-<federation off>} IDP_NAME=$IDP_NAME"
echo "PW=${PW:+set} FED_PW=${FED_PW:+set}"
