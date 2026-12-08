param location string = resourceGroup().location
param environmentId string
param identityId string
param image string
param registryServer string
param databaseSecretUri string
param adminPasswordSecretUri string
param postgresAdmin string = 'aegisxadmin'
param jobName string = 'aegisx-prod-migrate'

resource job 'Microsoft.App/jobs@2024-03-01' = {
  name: jobName
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identityId}': {} }
  }
  properties: {
    environmentId: environmentId
    configuration: {
      triggerType: 'Manual'
      replicaTimeout: 180
      replicaRetryLimit: 0
      manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      registries: [
        { server: registryServer, identity: identityId }
      ]
      secrets: [
        { name: 'database-url', keyVaultUrl: databaseSecretUri, identity: identityId }
        { name: 'bootstrap-password', keyVaultUrl: adminPasswordSecretUri, identity: identityId }
      ]
    }
    template: {
      containers: [
        {
          name: 'migrate'
          image: image
          command: ['python', '-m', 'app.migrate']
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: [
            { name: 'RUNTIME_DATABASE_URL', secretRef: 'database-url' }
            { name: 'POSTGRES_ADMIN_PASSWORD', secretRef: 'bootstrap-password' }
            { name: 'POSTGRES_ADMIN', value: postgresAdmin }
          ]
        }
      ]
    }
  }
}
