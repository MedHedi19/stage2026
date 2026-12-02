import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';
import { execFile } from 'child_process';
import { promisify } from 'util';
import * as fs from 'fs';
import * as os from 'os';
import { WazuhService } from '../wazuh/wazuh.service';
import { RealtimeGateway } from '../realtime/realtime.gateway';
import { BlacklistEntry } from '../firewall/entities/blacklist-entry.entity';
import { WhitelistEntry } from '../firewall/entities/whitelist-entry.entity';

const execFileAsync = promisify(execFile);

export type HealthState = 'up' | 'degraded' | 'down';

export interface ServiceCheckResult {
  id: string;
  name: string;
  status: HealthState;
  systemdStatus?: string;
  latencyMs?: number;
  details: string;
}

@Injectable()
export class MonitoringService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly wazuhService: WazuhService,
    private readonly realtimeGateway: RealtimeGateway,
    @InjectRepository(BlacklistEntry)
    private readonly blacklistRepo: Repository<BlacklistEntry>,
    @InjectRepository(WhitelistEntry)
    private readonly whitelistRepo: Repository<WhitelistEntry>,
  ) {}

  private async getSystemdState(unit: string): Promise<string | undefined> {
    if (process.platform !== 'linux') return undefined;
    try {
      const { stdout } = await execFileAsync(
        'systemctl',
        ['is-active', unit],
        { timeout: 2000 },
      );
      return stdout.trim() || 'unknown';
    } catch (err: any) {
      const out = String(err?.stdout || '').trim();
      return out || 'inactive';
    }
  }

  private async checkDatabase(): Promise<{
    service: ServiceCheckResult;
    activeBlacklistCount: number;
    whitelistCount: number;
  }> {
    const start = Date.now();
    const systemdStatus = await this.getSystemdState('mysql');
    try {
      await this.dataSource.query('SELECT 1');
      const [activeBlacklistCount, whitelistCount] = await Promise.all([
        this.blacklistRepo.count({ where: { active: true } }),
        this.whitelistRepo.count(),
      ]);
      return {
        service: {
          id: 'mysql',
          name: 'MySQL Database',
          status: 'up',
          systemdStatus,
          latencyMs: Date.now() - start,
          details: `Connected (${activeBlacklistCount} active blocks, ${whitelistCount} whitelisted)`,
        },
        activeBlacklistCount,
        whitelistCount,
      };
    } catch (error: any) {
      return {
        service: {
          id: 'mysql',
          name: 'MySQL Database',
          status: 'down',
          systemdStatus,
          latencyMs: Date.now() - start,
          details: error?.message || 'Database connection failed',
        },
        activeBlacklistCount: 0,
        whitelistCount: 0,
      };
    }
  }

  private async checkWazuhManager(): Promise<{
    service: ServiceCheckResult;
    agents: any[];
  }> {
    const start = Date.now();
    const systemdStatus = await this.getSystemdState('wazuh-manager');
    try {
      const agents = await this.wazuhService.fetchAgents();
      const activeCount = agents.filter((a) => a.status === 'active').length;
      const status: HealthState =
        systemdStatus && systemdStatus !== 'active'
          ? 'degraded'
          : agents.length > 0 && activeCount === 0
            ? 'degraded'
            : 'up';

      return {
        service: {
          id: 'wazuh-manager',
          name: 'Wazuh Manager (:55000)',
          status,
          systemdStatus,
          latencyMs: Date.now() - start,
          details: `${activeCount}/${agents.length} agent(s) active`,
        },
        agents,
      };
    } catch (error: any) {
      return {
        service: {
          id: 'wazuh-manager',
          name: 'Wazuh Manager (:55000)',
          status: 'down',
          systemdStatus,
          latencyMs: Date.now() - start,
          details: error?.message || 'Wazuh API unreachable',
        },
        agents: [],
      };
    }
  }

  private async checkWazuhIndexer(): Promise<ServiceCheckResult> {
    const systemdStatus = await this.getSystemdState('wazuh-indexer');
    try {
      const health = await this.wazuhService.getIndexerHealth();
      let status: HealthState = 'up';
      if (health.status === 'red' || (systemdStatus && systemdStatus !== 'active')) {
        status = 'down';
      } else if (health.status === 'yellow') {
        status = 'degraded';
      }

      return {
        id: 'wazuh-indexer',
        name: 'Wazuh Indexer (:9200)',
        status,
        systemdStatus,
        latencyMs: health.latencyMs,
        details: `Cluster ${health.status.toUpperCase()} · ${health.numberOfNodes ?? 1} node(s), ${health.activeShards ?? 0} shards`,
      };
    } catch (error: any) {
      return {
        id: 'wazuh-indexer',
        name: 'Wazuh Indexer (:9200)',
        status: 'down',
        systemdStatus,
        details: error?.message || 'OpenSearch unreachable',
      };
    }
  }

  private async checkSuricata(): Promise<ServiceCheckResult> {
    const systemdStatus = await this.getSystemdState('suricata');
    const evePath = process.env.SURICATA_EVE_FILE || '/var/log/suricata/eve.json';
    let eveInfo = '';
    let eveReadable = false;

    try {
      const stat = await fs.promises.stat(evePath);
      eveReadable = true;
      const ageSec = Math.max(0, Math.round((Date.now() - stat.mtimeMs) / 1000));
      eveInfo = `eve.json updated ${ageSec}s ago`;
    } catch {
      eveInfo = process.platform === 'linux' ? 'eve.json not readable by app user' : 'Non-Linux host';
    }

    let status: HealthState = 'up';
    if (systemdStatus) {
      status = systemdStatus === 'active' ? 'up' : 'down';
    } else if (!eveReadable) {
      status = 'degraded';
    }

    return {
      id: 'suricata',
      name: 'Suricata IDS',
      status,
      systemdStatus,
      details: systemdStatus ? `systemd: ${systemdStatus} · ${eveInfo}` : eveInfo,
    };
  }

  private async checkFilebeat(): Promise<ServiceCheckResult> {
    const systemdStatus = await this.getSystemdState('filebeat');
    const status: HealthState = systemdStatus
      ? systemdStatus === 'active'
        ? 'up'
        : 'down'
      : 'degraded';

    return {
      id: 'filebeat',
      name: 'Filebeat Shipper',
      status,
      systemdStatus,
      details: systemdStatus
        ? `systemd: ${systemdStatus}`
        : 'systemd status unavailable on current OS',
    };
  }

  private async checkKernelIpset(
    dbActiveCount: number,
  ): Promise<{ service: ServiceCheckResult; kernelEntries: number | null }> {
    if (process.platform !== 'linux') {
      return {
        service: {
          id: 'ipset',
          name: 'IPS Firewall (ipset)',
          status: 'degraded',
          details: `${dbActiveCount} active DB block(s) (kernel ipset requires Linux)`,
        },
        kernelEntries: null,
      };
    }

    try {
      const { stdout } = await execFileAsync(
        'sudo',
        ['-n', 'ipset', 'list', 'blacklist', '-t'],
        { timeout: 2000 },
      );
      const match = stdout.match(/Number of entries:\s*(\d+)/i);
      const kernelEntries = match ? parseInt(match[1], 10) : null;
      return {
        service: {
          id: 'ipset',
          name: 'IPS Firewall (ipset)',
          status: 'up',
          details:
            kernelEntries !== null
              ? `${kernelEntries} kernel entries (${dbActiveCount} active in DB)`
              : `ipset active (${dbActiveCount} active in DB)`,
        },
        kernelEntries,
      };
    } catch {
      return {
        service: {
          id: 'ipset',
          name: 'IPS Firewall (ipset)',
          status: 'up',
          details: `${dbActiveCount} active block(s) tracked in DB`,
        },
        kernelEntries: null,
      };
    }
  }

  private async getHostMetrics() {
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;
    const [load1m] = os.loadavg();

    let diskTotalBytes: number | null = null;
    let diskUsedBytes: number | null = null;
    let diskUsedPercent: number | null = null;

    try {
      const targetPath = process.platform === 'win32' ? process.cwd() : '/';
      const statfs = await fs.promises.statfs(targetPath);
      const total = Number(statfs.blocks) * Number(statfs.bsize);
      const avail = Number(statfs.bavail) * Number(statfs.bsize);
      diskTotalBytes = total;
      diskUsedBytes = Math.max(0, total - avail);
      diskUsedPercent =
        total > 0 ? Math.round((diskUsedBytes / total) * 1000) / 10 : 0;
    } catch {
      // Ignore if statfs is unsupported
    }

    return {
      hostname: os.hostname(),
      platform: `${os.type()} ${os.release()}`,
      uptimeSeconds: Math.floor(os.uptime()),
      processUptimeSeconds: Math.floor(process.uptime()),
      cpuCount: os.cpus().length,
      loadAvg1m: Math.round(load1m * 100) / 100,
      memoryTotalBytes: totalMem,
      memoryUsedBytes: usedMem,
      memoryUsedPercent:
        totalMem > 0 ? Math.round((usedMem / totalMem) * 1000) / 10 : 0,
      diskTotalBytes,
      diskUsedBytes,
      diskUsedPercent,
    };
  }

  async getSystemHealth() {
    const [dbResult, wazuhMgr, indexer, suricata, filebeat, host] =
      await Promise.all([
        this.checkDatabase(),
        this.checkWazuhManager(),
        this.checkWazuhIndexer(),
        this.checkSuricata(),
        this.checkFilebeat(),
        this.getHostMetrics(),
      ]);

    const ipsetResult = await this.checkKernelIpset(
      dbResult.activeBlacklistCount,
    );
    const stream = this.realtimeGateway.getStreamStatus();

    const backendStreamService: ServiceCheckResult = {
      id: 'realtime-stream',
      name: 'Real-Time Alert Stream',
      status:
        stream.mode === 'file-tail' && stream.fileReadable
          ? 'up'
          : stream.lastError
            ? 'degraded'
            : 'degraded',
      details:
        stream.mode === 'file-tail'
          ? `Tailing alerts.json · ${stream.connectedClients} WS client(s), ${stream.alertsProcessedCount} alerts streamed`
          : `OpenSearch polling fallback · ${stream.connectedClients} WS client(s)${stream.lastError ? ` (${stream.lastError})` : ''}`,
    };

    const services: ServiceCheckResult[] = [
      backendStreamService,
      dbResult.service,
      wazuhMgr.service,
      indexer,
      suricata,
      filebeat,
      ipsetResult.service,
    ];

    const hasDown = services.some((s) => s.status === 'down');
    const hasDegraded = services.some((s) => s.status === 'degraded');
    const overallStatus = hasDown
      ? 'down'
      : hasDegraded
        ? 'degraded'
        : 'healthy';

    return {
      overallStatus,
      checkedAt: new Date().toISOString(),
      services,
      stream,
      agents: wazuhMgr.agents,
      host,
      firewallSummary: {
        activeBlacklistCount: dbResult.activeBlacklistCount,
        whitelistCount: dbResult.whitelistCount,
        kernelBlacklistEntries: ipsetResult.kernelEntries,
      },
    };
  }
}
