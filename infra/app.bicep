@description('Existing Container Apps environment with private PostgreSQL connectivity.')
param environmentId string
param location string = resourceGroup().location
param appName string = 'aegisx'
@description('Immutable image reference, including registry hostname and digest.')
param image string
param registryServer string
param identityId string
param databaseSecretUri string
param apiKeySecretUri string = ''
param reviewerKeySecretUri string = ''
@description('Key Vault secret URI of the tenant-administration key (32+ random characters, distinct from other keys). Leave empty to disable the /admin API.')
param adminKeySecretUri string = ''
@description('Seconds before a proposal awaiting review expires (1 to 2592000).')
@minValue(1)
@maxValue(2592000)
param pendingTtlSeconds int = 86400
@allowed([
  'shared'
  'oidc'
])
param authMode string = 'shared'
param oidcIssuer string = ''
param oidcAudience string = ''
param oidcJwksUrl string = ''
param mcpUrl string = ''
param mcpTokenSecretUri string = ''
param enableSemanticInference bool = false
@description('Azure OpenAI endpoint for the optional independent LLM judge. Leave empty to disable it.')
param aoaiEndpoint string = ''
param aoaiJudgeDeployment string = ''
param browserClientId string = ''

resource runtime 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: last(split(identityId, '/'))
}

var judgeEnabled = !empty(aoaiEndpoint) && !empty(aoaiJudgeDeployment)

resource api 'Microsoft.App/containerApps@2024-03-01' = {
  name: appName
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identityId}': {}
    }
  }
  properties: {
    environmentId: environmentId
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8000
        transport: 'auto'
        allowInsecure: false
      }
      registries: [
        {
          server: registryServer
          identity: identityId
        }
      ]
      secrets: concat([
        {
          name: 'database-url'
          keyVaultUrl: databaseSecretUri
          identity: identityId
        }
      ], authMode == 'shared' ? [
        {
          name: 'api-key'
          keyVaultUrl: apiKeySecretUri
          identity: identityId
        }
        {
          name: 'reviewer-key'
          keyVaultUrl: reviewerKeySecretUri
          identity: identityId
        }
      ] : [], empty(mcpTokenSecretUri) ? [] : [
        {
          name: 'mcp-token'
          keyVaultUrl: mcpTokenSecretUri
          identity: identityId
        }
      ], empty(adminKeySecretUri) ? [] : [
        {
          name: 'admin-key'
          keyVaultUrl: adminKeySecretUri
          identity: identityId
        }
      ])
    }
    template: {
      scale: {
        minReplicas: 1
        maxReplicas: 3
      }
      containers: [
        {
          name: 'api'
          image: image
          resources: {
            cpu: enableSemanticInference ? 2 : json('0.5')
            memory: enableSemanticInference ? '4Gi' : '1Gi'
          }
          env: concat([
            {
              name: 'DATABASE_URL'
              secretRef: 'database-url'
            }
            {
              name: 'AEGISX_AUTH_MODE'
              value: authMode
            }
            {
              name: 'AEGISX_OIDC_ISSUER'
              value: oidcIssuer
            }
            {
              name: 'AEGISX_OIDC_AUDIENCE'
              value: oidcAudience
            }
            {
              name: 'AEGISX_OIDC_JWKS_URL'
              value: oidcJwksUrl
            }
            {
              name: 'AEGISX_MCP_URL'
              value: mcpUrl
            }
            {
              name: 'AEGISX_SEMANTIC_INFERENCE'
              value: enableSemanticInference ? '1' : '0'
            }
            {
              name: 'AEGISX_BROWSER_CLIENT_ID'
              value: browserClientId
            }
            {
              name: 'AEGISX_PENDING_TTL_SECONDS'
              value: string(pendingTtlSeconds)
            }
          ], judgeEnabled ? [
            {
              name: 'AEGISX_AOAI_ENDPOINT'
              value: aoaiEndpoint
            }
            {
              name: 'AEGISX_AOAI_JUDGE_DEPLOYMENT'
              value: aoaiJudgeDeployment
            }
            {
              name: 'AZURE_CLIENT_ID'
              value: runtime.properties.clientId
            }
          ] : [], authMode == 'shared' ? [
            {
              name: 'AEGISX_API_KEY'
              secretRef: 'api-key'
            }
            {
              name: 'AEGISX_REVIEWER_KEY'
              secretRef: 'reviewer-key'
            }
          ] : [], empty(mcpTokenSecretUri) ? [] : [
            {
              name: 'AEGISX_MCP_TOKEN'
              secretRef: 'mcp-token'
            }
          ], empty(adminKeySecretUri) ? [] : [
            {
              name: 'AEGISX_ADMIN_KEY'
              secretRef: 'admin-key'
            }
          ])
          probes: [
            {
              type: 'Startup'
              httpGet: {
                path: '/health/live'
                port: 8000
              }
              periodSeconds: 5
              failureThreshold: 36
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/health/ready'
                port: 8000
              }
              timeoutSeconds: 8
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/health/live'
                port: 8000
              }
            }
          ]
        }
      ]
    }
  }
}

output baseUrl string = 'https://${api.properties.configuration.ingress.fqdn}'
