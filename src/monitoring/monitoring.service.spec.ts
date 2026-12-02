import { MonitoringService } from './monitoring.service';

describe('MonitoringService', () => {
  it('aggregates health across database, wazuh, indexer, stream, and host', async () => {
    const dataSource = { query: jest.fn().mockResolvedValue([{ '1': 1 }]) };
    const wazuhService = {
      fetchAgents: jest.fn().mockResolvedValue([
        { id: '000', name: 'sensor-1', status: 'active', ip: '127.0.0.1' },
      ]),
      getIndexerHealth: jest.fn().mockResolvedValue({
        status: 'green',
        clusterName: 'wazuh-cluster',
        numberOfNodes: 1,
        activeShards: 12,
        latencyMs: 18,
      }),
    };
    const realtimeGateway = {
      getStreamStatus: jest.fn().mockReturnValue({
        mode: 'file-tail',
        alertsFilePath: '/var/ossec/logs/alerts/alerts.json',
        fileReadable: true,
        alertsFileMtime: '2026-12-02T20:00:00.000Z',
        alertsFileSizeBytes: 1024,
        lastAlertAt: '2026-12-02T20:00:00.000Z',
        alertsProcessedCount: 5,
        connectedClients: 1,
        lastError: null,
      }),
    };
    const blacklistRepo = { count: jest.fn().mockResolvedValue(3) };
    const whitelistRepo = { count: jest.fn().mockResolvedValue(2) };

    const service = new MonitoringService(
      dataSource as any,
      wazuhService as any,
      realtimeGateway as any,
      blacklistRepo as any,
      whitelistRepo as any,
    );

    const health = await service.getSystemHealth();

    expect(health.services.find((s) => s.id === 'mysql')?.status).toBe('up');
    expect(health.services.find((s) => s.id === 'wazuh-manager')?.status).toBe(
      'up',
    );
    expect(health.services.find((s) => s.id === 'realtime-stream')?.status).toBe(
      'up',
    );
    expect(health.agents).toHaveLength(1);
    expect(health.firewallSummary.activeBlacklistCount).toBe(3);
    expect(health.host.cpuCount).toBeGreaterThan(0);
  });

  it('reports down when database and wazuh services fail', async () => {
    const dataSource = {
      query: jest.fn().mockRejectedValue(new Error('DB down')),
    };
    const wazuhService = {
      fetchAgents: jest.fn().mockRejectedValue(new Error('Wazuh down')),
      getIndexerHealth: jest.fn().mockRejectedValue(new Error('Indexer down')),
    };
    const realtimeGateway = {
      getStreamStatus: jest.fn().mockReturnValue({
        mode: 'opensearch-fallback',
        alertsFilePath: '/var/ossec/logs/alerts/alerts.json',
        fileReadable: false,
        alertsFileMtime: null,
        alertsFileSizeBytes: null,
        lastAlertAt: null,
        alertsProcessedCount: 0,
        connectedClients: 0,
        lastError: 'EACCES',
      }),
    };
    const blacklistRepo = { count: jest.fn().mockResolvedValue(0) };
    const whitelistRepo = { count: jest.fn().mockResolvedValue(0) };

    const service = new MonitoringService(
      dataSource as any,
      wazuhService as any,
      realtimeGateway as any,
      blacklistRepo as any,
      whitelistRepo as any,
    );

    const health = await service.getSystemHealth();

    expect(health.overallStatus).toBe('down');
    expect(health.services.find((s) => s.id === 'mysql')?.status).toBe('down');
    expect(health.services.find((s) => s.id === 'wazuh-manager')?.status).toBe(
      'down',
    );
    expect(health.services.find((s) => s.id === 'wazuh-indexer')?.status).toBe(
      'down',
    );
  });
});
