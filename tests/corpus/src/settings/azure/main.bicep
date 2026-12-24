@description('The oldest version of TLS that is let in')
@allowed(['TLS1_2', 'TLS1_3'])
param oldest string = 'TLS1_2'

resource files 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'files${uniqueString(resourceGroup().id)}'
  location: resourceGroup().location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: oldest
  }
}

resource signing 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  name: 'vault/signing'
  properties: {
    kty: 'EC'
    curveName: 'P-384'
  }
}

resource office 'Microsoft.Network/connections@2023-09-01' = {
  name: 'office'
  location: resourceGroup().location
  properties: {
    connectionType: 'Vnet2Vnet'
    ipsecPolicies: [
      {
        saLifeTimeSeconds: 3600
        saDataSizeKilobytes: 0
        ipsecEncryption: 'GCMAES256'
        ipsecIntegrity: 'GCMAES256'
        ikeEncryption: 'AES256'
        ikeIntegrity: 'SHA384'
        dhGroup: 'DHGroup14'
        pfsGroup: 'ECP384'
      }
    ]
  }
}
