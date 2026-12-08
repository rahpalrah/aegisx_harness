param appName string = 'aegisx-prod-api'
param actionGroupId string = ''
param restartThreshold int = 3
param averageLatencyMs int = 2000
param serverErrorThreshold int = 5

resource api 'Microsoft.App/containerApps@2024-03-01' existing = {
  name: appName
}

var rules = [
  {
    name: 'restarts'
    metric: 'RestartCount'
    aggregation: 'Total'
    threshold: restartThreshold
    severity: 2
    dimensions: []
  }
  {
    name: 'latency'
    metric: 'ResponseTime'
    aggregation: 'Average'
    threshold: averageLatencyMs
    severity: 3
    dimensions: []
  }
  {
    name: 'server-errors'
    metric: 'Requests'
    aggregation: 'Total'
    threshold: serverErrorThreshold
    severity: 2
    dimensions: [
      {
        name: 'statusCodeCategory'
        operator: 'Include'
        values: ['5xx']
      }
    ]
  }
]

resource alerts 'Microsoft.Insights/metricAlerts@2018-03-01' = [for rule in rules: {
  name: '${appName}-${rule.name}'
  location: 'global'
  properties: {
    description: 'AegisX API ${rule.name}'
    enabled: true
    autoMitigate: true
    evaluationFrequency: 'PT1M'
    windowSize: 'PT5M'
    severity: rule.severity
    scopes: [api.id]
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: rule.name
          criterionType: 'StaticThresholdCriterion'
          metricNamespace: 'Microsoft.App/containerapps'
          metricName: rule.metric
          timeAggregation: rule.aggregation
          operator: 'GreaterThanOrEqual'
          threshold: rule.threshold
          dimensions: rule.dimensions
        }
      ]
    }
    actions: empty(actionGroupId) ? [] : [
      { actionGroupId: actionGroupId }
    ]
  }
}]
