param location string = resourceGroup().location
param environmentId string
param identityId string
param registryServer string
param image string
param tokenSecretUri string
param mcpUrl string

resource job 'Microsoft.App/jobs@2024-03-01' = {
  name: 'aegisx-prod-itsm-smoke'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identityId}': {} }
  }
  properties: {
    environmentId: environmentId
    configuration: {
      triggerType: 'Manual'
      replicaTimeout: 120
      replicaRetryLimit: 0
      manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      registries: [
        { server: registryServer, identity: identityId }
      ]
      secrets: [
        { name: 'mcp-token', keyVaultUrl: tokenSecretUri, identity: identityId }
      ]
    }
    template: {
      containers: [
        {
          name: 'smoke'
          image: image
          command: ['python', '-c']
          args: [
            '''
import os
import httpx
from app.incident_mcp import observe_incident
with httpx.Client(trust_env=False, timeout=10) as client:
    response = client.post(os.environ["AEGISX_MCP_URL"], json={})
    assert response.status_code == 401, response.status_code
observation = observe_incident("INC-SANDBOX-01")
assert observation == {"source": "itsm_mcp", "incident_ref": "INC-SANDBOX-01", "status": "open"}, observation
print("Private MCP rejected anonymous access and returned the authenticated seed observation.")
'''
          ]
          env: [
            { name: 'AEGISX_MCP_URL', value: mcpUrl }
            { name: 'AEGISX_MCP_TOKEN', secretRef: 'mcp-token' }
          ]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
        }
      ]
    }
  }
}
