#!/usr/bin/env bash
set -euo pipefail

payload="${1:?payload}"
output="${2:?output}"
endpoint="${ARTIFACT_SIGNING_ENDPOINT:?}"
account="${ARTIFACT_SIGNING_ACCOUNT:?}"
profile="${ARTIFACT_SIGNING_CERTIFICATE_PROFILE:?}"
tool="${COSESIGNTOOL_TOOLS_DIR:?}/CoseSignTool"

# ubuntu-slim runners expose IMDS; DefaultAzureCredential may pick the host
# managed identity (no Signer role) and Artifact Signing returns 403. Prefer an
# explicit codesigning token from the identity azure/login just established.
token="$(az account get-access-token --resource https://codesigning.azure.net --query accessToken -o tsv)"
test -n "$token"

"$tool" sign \
  --payload "$payload" \
  --SignatureFile "$output" \
  --ep \
  --scitt false \
  --cp azure-artifact-signing \
  --aas-endpoint "${endpoint%/}" \
  --aas-account-name "$account" \
  --aas-cert-profile-name "$profile" \
  --aas-access-token "$token"

test -s "$output"
echo "signed $output"
