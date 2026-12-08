[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ResourceGroup,
    [Parameter(Mandatory)] [string] $RegistryName,
    [Parameter(Mandatory)] [string] $Image,
    [Parameter(Mandatory)] [uri] $DatabaseSecretUri,
    [Parameter(Mandatory)] [uri] $OidcIssuer,
    [Parameter(Mandatory)] [string] $OidcAudience,
    [Parameter(Mandatory)] [uri] $OidcJwksUrl,
    [uri] $AdminKeySecretUri,
    [ValidateRange(1, 2592000)] [int] $PendingTtlSeconds = 86400,
    [uri] $AoaiEndpoint,
    [string] $AoaiJudgeDeployment,
    [string] $AoaiResourceId,
    [switch] $SkipAnchor,
    [switch] $VerifyAnchor,
    [ValidateRange(1, 146000)] [int] $AnchorRetentionDays = 365,
    [string] $AnchorJobName = 'aegisx-prod-anchor',
    [switch] $EnableSemanticInference,
    [string] $McpUrl = '',
    [string] $McpTokenSecretUri = '',
    [string] $BrowserClientId = '',
    [string] $FoundationDeployment = 'aegisx-prod-foundation',
    [string] $AppName = 'aegisx-prod-api',
    [string] $JobName = 'aegisx-prod-migrate'
)

$ErrorActionPreference = 'Stop'

function Invoke-Azure {
    param([Parameter(ValueFromRemainingArguments)] [string[]] $Arguments)
    $result = & az @Arguments --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw "Azure CLI operation failed with exit code $LASTEXITCODE" }
    $result
}

function Grant-ResourceRole {
    param([string] $Principal, [string] $Role, [string] $Scope)
    $assignments = Invoke-Azure role assignment list --scope $Scope --assignee $Principal --output json |
        ConvertFrom-Json
    if (-not ($assignments | Where-Object { $_.roleDefinitionName -eq $Role -and $_.scope -eq $Scope })) {
        Invoke-Azure role assignment create --scope $Scope --role $Role --assignee-object-id $Principal `
            --assignee-principal-type ServicePrincipal --output none
    }
}

if ($Image -notmatch '@sha256:[a-f0-9]{64}$') { throw 'An immutable image digest is required' }
if ($DatabaseSecretUri.Scheme -ne 'https' -or $OidcIssuer.Scheme -ne 'https' -or $OidcJwksUrl.Scheme -ne 'https') {
    throw 'Database secret and identity endpoints must use HTTPS'
}

$foundation = Invoke-Azure deployment group show -g $ResourceGroup -n $FoundationDeployment --output json |
    ConvertFrom-Json
if ($foundation.properties.provisioningState -ne 'Succeeded') { throw 'Azure foundation is not ready' }
$outputs = $foundation.properties.outputs
$vaultName = $outputs.vaultName.value
$vault = Invoke-Azure keyvault show --name $vaultName --query id --output tsv
$registry = Invoke-Azure acr show --name $RegistryName --output json | ConvertFrom-Json
if (-not $Image.StartsWith("$($registry.loginServer)/", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Image must be stored in the configured registry'
}
$databaseSecretName = ($DatabaseSecretUri.AbsolutePath -split '/')[2]
if ($DatabaseSecretUri.Host -ne "$vaultName.vault.azure.net" -or
    $databaseSecretName -notmatch '^[a-zA-Z0-9-]+$' -or $databaseSecretName -eq 'postgres-bootstrap-password') {
    throw 'Use a dedicated runtime database secret in the foundation vault'
}
$adminSecretName = $null
if ($AdminKeySecretUri) {
    $adminSecretName = ($AdminKeySecretUri.AbsolutePath -split '/')[2]
    if ($AdminKeySecretUri.Scheme -ne 'https' -or $AdminKeySecretUri.Host -ne "$vaultName.vault.azure.net" -or
        $adminSecretName -notmatch '^[a-zA-Z0-9-]+$' -or $adminSecretName -in @('postgres-bootstrap-password', $databaseSecretName)) {
        throw 'Use a dedicated admin key secret in the foundation vault'
    }
}
if ($AoaiEndpoint -and ($AoaiEndpoint.Scheme -ne 'https' -or -not $AoaiJudgeDeployment)) {
    throw 'The judge needs an https Azure OpenAI endpoint and a deployment name'
}
$runtimePrincipal = $outputs.identityPrincipalId.value
$migrationPrincipal = $outputs.migrationIdentityPrincipalId.value
foreach ($principal in @($runtimePrincipal, $migrationPrincipal)) {
    Grant-ResourceRole $principal 'AcrPull' $registry.id
    Grant-ResourceRole $principal 'Key Vault Secrets User' "$vault/secrets/$databaseSecretName"
}
Grant-ResourceRole $migrationPrincipal 'Key Vault Secrets User' "$vault/secrets/postgres-bootstrap-password"
if ($AoaiResourceId) { Grant-ResourceRole $runtimePrincipal 'Cognitive Services OpenAI User' $AoaiResourceId }
if ($adminSecretName) { Grant-ResourceRole $runtimePrincipal 'Key Vault Secrets User' "$vault/secrets/$adminSecretName" }

$environment = $outputs.environmentId.value
$location = Invoke-Azure resource show --ids $environment --query location --output tsv
$common = @("environmentId=$environment", "location=$location", "image=$Image",
    "registryServer=$($registry.loginServer)", "databaseSecretUri=$DatabaseSecretUri")
Invoke-Azure deployment group create --resource-group $ResourceGroup --name "$JobName-release" `
    --template-file (Join-Path $PSScriptRoot 'migration-job.bicep') --parameters @common "jobName=$JobName" `
    "identityId=$($outputs.migrationIdentityId.value)" `
    "adminPasswordSecretUri=https://$vaultName.vault.azure.net/secrets/postgres-bootstrap-password" --output none

$execution = Invoke-Azure containerapp job start --resource-group $ResourceGroup --name $JobName --query name --output tsv
if (-not $execution) { throw 'Migration job did not return an execution name' }
$successful = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    $status = Invoke-Azure containerapp job execution show -g $ResourceGroup -n $JobName `
        --job-execution-name $execution --query properties.status --output tsv
    if ($status -eq 'Succeeded') { $successful = $true; break }
    if ($status -in @('Failed', 'Stopped', 'Degraded')) { throw "Migration ended with status $status" }
    Start-Sleep -Seconds 5
}
if (-not $successful) { throw "Timed out waiting for migration $execution" }

$base = Invoke-Azure deployment group create --resource-group $ResourceGroup --name "$AppName-release" `
    --template-file (Join-Path $PSScriptRoot 'app.bicep') --parameters @common "appName=$AppName" `
    "identityId=$($outputs.identityId.value)" 'authMode=oidc' "oidcIssuer=$OidcIssuer" `
    "oidcAudience=$OidcAudience" "oidcJwksUrl=$OidcJwksUrl" "pendingTtlSeconds=$PendingTtlSeconds" `
    "aoaiEndpoint=$(if ($AoaiEndpoint) { $AoaiEndpoint.AbsoluteUri.TrimEnd('/') } else { '' })" `
    "aoaiJudgeDeployment=$AoaiJudgeDeployment" `
    "adminKeySecretUri=$(if ($AdminKeySecretUri) { $AdminKeySecretUri } else { '' })" `
    "enableSemanticInference=$($EnableSemanticInference.IsPresent.ToString().ToLowerInvariant())" `
    "mcpUrl=$McpUrl" "mcpTokenSecretUri=$McpTokenSecretUri" "browserClientId=$BrowserClientId" `
    --query properties.outputs.baseUrl.value --output tsv
# Ingress keeps serving the previous revision until the new one is ready; wait for it so the
# checks below exercise the image just deployed, not the one it replaces.
$latest = $null
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    $revisions = Invoke-Azure containerapp show -g $ResourceGroup -n $AppName `
        --query '[properties.latestRevisionName, properties.latestReadyRevisionName]' --output tsv
    if ($revisions.Count -eq 2 -and $revisions[0] -eq $revisions[1]) { $latest = $revisions[0]; break }
    Start-Sleep -Seconds 10
}
if (-not $latest) { throw 'The new revision did not become ready within 10 minutes' }
$ready = $false
for ($attempt = 0; $attempt -lt 12; $attempt++) {
    try {
        $readiness = Invoke-RestMethod -Uri "$base/health/ready" -TimeoutSec 12
        if ($readiness.status -eq 'ready') { $ready = $true; break }
    } catch {
        if ($attempt -eq 11) { throw }
    }
    Start-Sleep -Seconds 5
}
if (-not $ready) { throw 'Deployed API did not pass readiness' }
if ($EnableSemanticInference) {
    $capabilities = Invoke-RestMethod -Uri "$base/health/capabilities" -TimeoutSec 12
    if (-not $capabilities.semantic_inference) { throw 'Deployed models did not pass startup inference' }
}
$spec = Invoke-RestMethod -Uri "$base/openapi.json" -TimeoutSec 12
if (-not $spec.paths.'/v2/workflows') { throw 'Deployed API is missing the v2 workflow contract' }
foreach ($required in @('/v2/usage', '/admin/tenants', '/v2/workflows/{workflow_id}/anchor', '/v2/workflows/{workflow_id}/compensate')) {
    if (-not $spec.paths.$required) { throw "Deployed API is missing $required" }
}
try {
    Invoke-RestMethod -Uri "$base/admin/tenants" -TimeoutSec 12 | Out-Null
    throw 'Unauthenticated admin access unexpectedly succeeded'
} catch {
    if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -notin @(401, 403)) { throw }
}
try {
    Invoke-RestMethod -Uri "$base/v2/workflows/$([guid]::NewGuid())" -TimeoutSec 12 | Out-Null
    throw 'Unauthenticated access unexpectedly succeeded'
} catch {
    if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 401) { throw }
}
if (-not $SkipAnchor) {
    Invoke-Azure deployment group create --resource-group $ResourceGroup --name "$AnchorJobName-release" `
        --template-file (Join-Path $PSScriptRoot 'anchor.bicep') --parameters `
        "environmentId=$environment" "location=$location" "image=$Image" "registryServer=$($registry.loginServer)" `
        "databaseSecretUri=$DatabaseSecretUri" "identityId=$($outputs.identityId.value)" `
        "jobName=$AnchorJobName" "retentionDays=$AnchorRetentionDays" --output none
    if ($VerifyAnchor) {
        # Role assignments can take minutes to propagate, so this is opt-in rather than a release gate.
        $anchorRun = Invoke-Azure containerapp job start --resource-group $ResourceGroup --name $AnchorJobName `
            --query name --output tsv
        $anchored = $false
        for ($attempt = 0; $attempt -lt 60; $attempt++) {
            $anchorStatus = Invoke-Azure containerapp job execution show -g $ResourceGroup -n $AnchorJobName `
                --job-execution-name $anchorRun --query properties.status --output tsv
            if ($anchorStatus -eq 'Succeeded') { $anchored = $true; break }
            if ($anchorStatus -in @('Failed', 'Stopped', 'Degraded')) { throw "Anchor job ended with status $anchorStatus" }
            Start-Sleep -Seconds 5
        }
        if (-not $anchored) { throw "Timed out waiting for anchor job $anchorRun" }
    }
}
$base
