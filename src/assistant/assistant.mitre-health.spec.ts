import { AssistantService } from './assistant.service';

describe('AssistantService MITRE & Health tools', () => {
  const conversationLogRepo = {
    create: jest.fn((value) => value),
    save: jest.fn(async (value) => value),
    find: jest.fn(async () => []),
  } as any;

  const wazuhService = {
    fetchRecentAlerts: jest.fn(async () => [
      {
        id: '1796233183.1',
        timestamp: '2026-12-02T18:39:43.708+0100',
        rule: {
          id: '86601',
          level: 5,
          description: 'Suricata: Alert - Possible SYN port scan detected',
          groups: ['ids', 'suricata'],
          mitre: {
            id: ['T1046'],
            tactic: ['Discovery'],
            technique: ['Network Service Discovery'],
          },
        },
        data: {
          src_ip: '192.168.101.130',
          dest_ip: '192.168.101.128',
        },
      },
    ]),
  } as any;

  const monitoringService = {
    getSystemHealth: jest.fn(async () => ({
      overallStatus: 'healthy',
      services: [{ id: 'suricata', name: 'Suricata IDS', status: 'up' }],
    })),
  } as any;

  const service = new AssistantService(
    conversationLogRepo,
    wazuhService,
    {} as any,
    {} as any,
    {} as any,
    {} as any,
    {} as any,
    monitoringService,
  );

  it('executes query_mitre_alerts filtered by MITRE technique ID', async () => {
    const res = await (service as any).executeToolCall(
      { name: 'query_mitre_alerts', args: { query: 'T1046', hours: 24 } },
      { userId: 1, username: 'admin', userMessage: 'T1046', userRole: 'admin' },
    );

    expect(res.result.success).toBe(true);
    expect(res.result.totalMatchedAlerts).toBe(1);
    expect(res.result.techniques[0]).toEqual(
      expect.objectContaining({
        id: 'T1046',
        count: 1,
        sourceIps: ['192.168.101.130'],
      }),
    );
  });

  it('executes get_system_health via MonitoringService', async () => {
    const res = await (service as any).executeToolCall(
      { name: 'get_system_health', args: {} },
      { userId: 1, username: 'admin', userMessage: 'health', userRole: 'admin' },
    );

    expect(res.result.success).toBe(true);
    expect(res.result.overallStatus).toBe('healthy');
    expect(monitoringService.getSystemHealth).toHaveBeenCalledTimes(1);
  });
});
