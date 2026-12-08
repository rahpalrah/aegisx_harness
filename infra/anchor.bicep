@description('Existing Container Apps environment (the VNet-integrated one from foundation.bicep).')
param environmentId string
param location string = resourceGroup().location
@description('Resource ID of the runtime user-assigned identity. It reads the database secret and writes anchors.')
param identityId string
@description('Immutable image reference, including registry hostname and digest.')
param image string
param registryServer string
param databaseSecretUri string
param jobName string = 'aegisx-prod-anchor'
@description('Globally unique storage account name (3-24 lowercase letters and digits).')
@minLength(3)
@maxLength(24)
param storageAccountName string = 'aegisxanch${uniqueString(resourceGroup().id)}'
param containerName string = 'anchors'
@allowed([
  'Standard_LRS'
  'Standard_ZRS'
  'Standard_GRS'
])
param storageSku string = 'Standard_ZRS'
@description('Retention, in days, during which anchor blobs cannot be modified or deleted.')
@minValue(1)
@maxValue(146000)
param retentionDays int = 365
@description('Cron expression (UTC) for the anchor job. Default: hourly.')
param schedule string = '0 * * * *'

// The Container Apps environment reaches this account over its public endpoint. Shared-key
// access is disabled, so every request needs an Entra token and a data-plane role assignment.
// To remove the public endpoint, add a Microsoft.Storage service endpoint to the app subnet
// (or a private endpoint) and set publicNetworkAccess to 'Disabled' with network rules.
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  kind: 'StorageV2'
  sku: { name: storageSku }
  properties: {
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowCrossTenantReplication: false
    publicNetworkAccess: 'Enabled'
    networkAcls: { defaultAction: 'Allow', bypass: 'AzureServices' }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
}

resource container 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: containerName
  properties: { publicAccess: 'None' }
}

// Time-based retention. The policy is created Unlocked so it can be tuned; lock it
// (irreversible) with `az storage container immutability-policy lock` once the period is final.
resource retention 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2023-05-01' = {
  parent: container
  name: 'default'
  properties: {
    immutabilityPeriodSinceCreationInDays: retentionDays
    allowProtectedAppendWrites: false
  }
}

resource runtime 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: last(split(identityId, '/'))
}

var storageBlobDataContributor = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'

resource writer 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: container
  name: guid(container.id, runtime.id, storageBlobDataContributor)
  properties: {
    principalId: runtime.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributor)
  }
}

resource job 'Microsoft.App/jobs@2024-03-01' = {
  name: jobName
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identityId}': {} }
  }
  dependsOn: [writer, retention]
  properties: {
    environmentId: environmentId
    configuration: {
      triggerType: 'Schedule'
      replicaTimeout: 600
      replicaRetryLimit: 1
      scheduleTriggerConfig: {
        cronExpression: schedule
        parallelism: 1
        replicaCompletionCount: 1
      }
      registries: [
        { server: registryServer, identity: identityId }
      ]
      secrets: [
        { name: 'database-url', keyVaultUrl: databaseSecretUri, identity: identityId }
      ]
    }
    template: {
      containers: [
        {
          name: 'anchor'
          image: image
          command: ['python', '-m', 'app.anchor']
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: [
            { name: 'DATABASE_URL', secretRef: 'database-url' }
            { name: 'AEGISX_ANCHOR_ACCOUNT_URL', value: storage.properties.primaryEndpoints.blob }
            { name: 'AEGISX_ANCHOR_CONTAINER', value: containerName }
            { name: 'AZURE_CLIENT_ID', value: runtime.properties.clientId }
          ]
        }
      ]
    }
  }
}

output storageAccountName string = storage.name
output containerName string = container.name
output jobName string = job.name
