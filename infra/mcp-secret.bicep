param vaultName string
@secure()
param token string

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
}

resource credential 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'itsm-mcp-token'
  properties: { value: token }
}

output secretUri string = '${vault.properties.vaultUri}secrets/${credential.name}'
