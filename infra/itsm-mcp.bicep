param location string = resourceGroup().location
param appName string = 'aegisx-prod-itsm-mcp'
param environmentId string
param identityId string
param registryServer string
param image string
param tokenSecretUri string

resource mcp 'Microsoft.App/containerApps@2024-03-01' = {
  name: appName
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identityId}': {} }
  }
  properties: {
    environmentId: environmentId
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: { external: false, targetPort: 8000, transport: 'auto', allowInsecure: false }
      secrets: [
        { name: 'mcp-token', keyVaultUrl: tokenSecretUri, identity: identityId }
      ]
      registries: [
        { server: registryServer, identity: identityId }
      ]
    }
    template: {
      scale: { minReplicas: 1, maxReplicas: 1 }
      containers: [
        {
          name: 'mcp'
          image: image
          command: ['uvicorn', 'app.hosted_itsm:app', '--host', '0.0.0.0', '--port', '8000']
          env: [
            { name: 'AEGISX_MCP_TOKEN', secretRef: 'mcp-token' }
          ]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          probes: [
            { type: 'Readiness', httpGet: { path: '/health/live', port: 8000 } }
            { type: 'Liveness', httpGet: { path: '/health/live', port: 8000 } }
          ]
        }
      ]
    }
  }
}

output mcpUrl string = 'https://${mcp.properties.configuration.ingress.fqdn}/mcp'
