import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ConfigService } from '@nestjs/config';
import { RealtimeGateway } from './realtime.gateway';
import { BlockSource } from '../firewall/entities/blacklist-entry.entity';

describe('RealtimeGateway', () => {
  let tmpDir: string;
  let alertsFile: string;
  let gateway: RealtimeGateway;
  let emitMock: jest.Mock;
  let wazuhService: { fetchRecentAlerts: jest.Mock };
  let whitelistService: { isWhitelisted: jest.Mock };
  let blacklistService: { isBlacklisted: jest.Mock; block: jest.Mock };
  let threatIntelService: { checkIp: jest.Mock };

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'realtime-gateway-'));
    alertsFile = path.join(tmpDir, 'alerts.json');
    fs.writeFileSync(alertsFile, '', 'utf8');

    const configService = {
      get: jest.fn((key: string) =>
        key === 'WAZUH_ALERTS_FILE' ? alertsFile : undefined,
      ),
    } as unknown as ConfigService;

    wazuhService = { fetchRecentAlerts: jest.fn().mockResolvedValue([]) };
    whitelistService = { isWhitelisted: jest.fn().mockResolvedValue(false) };
    blacklistService = {
      isBlacklisted: jest.fn().mockResolvedValue(false),
      block: jest.fn().mockResolvedValue({}),
    };
    threatIntelService = { checkIp: jest.fn().mockResolvedValue(null) };

    gateway = new RealtimeGateway(
      configService,
      wazuhService as any,
      whitelistService as any,
      blacklistService as any,
      threatIntelService as any,
    );

    emitMock = jest.fn();
    gateway.server = { emit: emitMock } as any;
    gateway.onModuleInit();
  });

  afterEach(() => {
    gateway.onModuleDestroy();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('tails new alerts from alerts.json without polling OpenSearch and deduplicates concurrent auto-blocks', async () => {
    const line1 = JSON.stringify({
      id: '1796228526.1',
      timestamp: '2026-12-02T17:22:06.256+0100',
      rule: {
        id: '86601',
        level: 3,
        description: 'Suricata: Alert - BLOCKED - SYN port scan',
        groups: ['ids', 'suricata'],
      },
      agent: { id: '000', name: 'sensor' },
      data: {
        src_ip: '192.168.101.130',
        dest_ip: '192.168.101.128',
        src_port: '39955',
        dest_port: '3',
        proto: 'TCP',
        alert: { signature_id: '1000011' },
      },
    });
    const line2 = JSON.stringify({
      id: '1796228526.2',
      timestamp: '2026-12-02T17:22:06.260+0100',
      rule: {
        id: '86601',
        level: 3,
        description: 'Suricata: Alert - Possible SYN port scan detected',
        groups: ['ids', 'suricata'],
      },
      agent: { id: '000', name: 'sensor' },
      data: {
        src_ip: '192.168.101.130',
        dest_ip: '192.168.101.128',
        src_port: '39955',
        dest_port: '88',
        proto: 'TCP',
        alert: { signature_id: '1000001' },
      },
    });

    fs.appendFileSync(alertsFile, `${line1}\n${line2}\n`, 'utf8');
    await gateway.handleRealtimeTick();
    await new Promise((r) => setTimeout(r, 20));

    expect(wazuhService.fetchRecentAlerts).not.toHaveBeenCalled();
    expect(emitMock).toHaveBeenCalledTimes(2);
    expect(emitMock).toHaveBeenNthCalledWith(
      1,
      'new-alert',
      expect.objectContaining({
        id: '1796228526.1',
        rule: expect.objectContaining({
          mitre: {
            id: ['T1046'],
            tactic: ['Discovery'],
            technique: ['Network Service Discovery'],
          },
        }),
        data: expect.objectContaining({
          src_ip: '192.168.101.130',
          src_port: 39955,
          dest_port: 3,
          protocol: 'TCP',
        }),
      }),
    );
    expect(blacklistService.block).toHaveBeenCalledTimes(1);
    expect(blacklistService.block).toHaveBeenCalledWith(
      '192.168.101.130',
      'Auto-blocked: Suricata: Alert - BLOCKED - SYN port scan',
      BlockSource.AUTO,
      null,
      null,
      undefined,
    );
  });

  it('handles partial writes across ticks and skips non-autoblock alerts without DB lookups', async () => {
    const pamLine = JSON.stringify({
      id: '1796228527.1',
      timestamp: '2026-12-02T17:22:07.000+0100',
      rule: {
        id: '5501',
        level: 3,
        description: 'PAM: Login session opened.',
        groups: ['pam', 'syslog'],
      },
      agent: { id: '000', name: 'sensor' },
      data: { src_ip: '192.168.101.130' },
    });

    const half = Math.floor(pamLine.length / 2);
    fs.appendFileSync(alertsFile, pamLine.slice(0, half), 'utf8');
    await gateway.handleRealtimeTick();
    expect(emitMock).not.toHaveBeenCalled();

    fs.appendFileSync(alertsFile, `${pamLine.slice(half)}\n`, 'utf8');
    await gateway.handleRealtimeTick();
    await new Promise((r) => setTimeout(r, 20));

    expect(emitMock).toHaveBeenCalledTimes(1);
    expect(whitelistService.isWhitelisted).not.toHaveBeenCalled();
    expect(blacklistService.isBlacklisted).not.toHaveBeenCalled();
    expect(blacklistService.block).not.toHaveBeenCalled();
  });
});
