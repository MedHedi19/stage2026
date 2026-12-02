import {
  WebSocketGateway,
  WebSocketServer,
  OnGatewayInit,
  OnGatewayConnection,
  OnGatewayDisconnect,
  SubscribeMessage,
  MessageBody,
} from '@nestjs/websockets';
import { Server, Socket } from 'socket.io';
import { Interval } from '@nestjs/schedule';
import { ConfigService } from '@nestjs/config';
import {
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import * as fs from 'fs';
import { WazuhAlert, WazuhService } from '../wazuh/wazuh.service';
import { resolveAlertMitre } from '../common/mitre-mapper';
import { WhitelistService } from '../firewall/whitelist.service';
import { BlacklistService } from '../firewall/blacklist.service';
import { ThreatIntelService } from '../firewall/threat-intel.service';
import { BlockSource } from '../firewall/entities/blacklist-entry.entity';
import { AUTO_BLOCK_SIDS } from '../firewall/auto-block.config';

const DEFAULT_ALERTS_FILE = '/var/ossec/logs/alerts/alerts.json';
const FALLBACK_POLL_INTERVAL_MS = 2000;

@WebSocketGateway({
  cors: {
    origin: '*',
  },
})
export class RealtimeGateway
  implements
    OnGatewayInit,
    OnGatewayConnection,
    OnGatewayDisconnect,
    OnModuleInit,
    OnModuleDestroy
{
  private readonly logger = new Logger(RealtimeGateway.name);
  private readonly alertsFilePath: string;
  private seenAlertIds = new Set<string>();
  private blockingIps = new Set<string>();
  private isPolling = false;
  private isReadingFile = false;
  private fileModeEnabled = false;
  private fileOffset = 0;
  private fileInode = 0;
  private partialLineBuffer = '';
  private fileWatcher: fs.FSWatcher | null = null;
  private lastFallbackPollAt = 0;
  private lastAlertAt: string | null = null;
  private alertsProcessedCount = 0;
  private lastStreamError: string | null = null;

  @WebSocketServer()
  server: Server;

  constructor(
    private readonly configService: ConfigService,
    private readonly wazuhService: WazuhService,
    private readonly whitelistService: WhitelistService,
    private readonly blacklistService: BlacklistService,
    private readonly threatIntelService: ThreatIntelService,
  ) {
    this.alertsFilePath =
      this.configService.get<string>('WAZUH_ALERTS_FILE') ||
      DEFAULT_ALERTS_FILE;
  }

  onModuleInit() {
    this.initAlertsFileWatcher();
  }

  onModuleDestroy() {
    if (this.fileWatcher) {
      this.fileWatcher.close();
      this.fileWatcher = null;
    }
  }

  afterInit(server: Server) {
    this.logger.log('WebSocket Gateway Initialized');
  }

  handleConnection(client: Socket) {
    this.logger.log(`Client connected: ${client.id}`);
  }

  handleDisconnect(client: Socket) {
    this.logger.log(`Client disconnected: ${client.id}`);
  }

  @SubscribeMessage('ping_latency')
  handlePing(@MessageBody() data: { clientTime: number }) {
    return {
      clientTime: data?.clientTime || Date.now(),
      serverTime: Date.now(),
    };
  }

  private initAlertsFileWatcher(): void {
    try {
      fs.accessSync(this.alertsFilePath, fs.constants.R_OK);
      const stat = fs.statSync(this.alertsFilePath);
      this.fileOffset = stat.size;
      this.fileInode = stat.ino;
      this.fileModeEnabled = true;

      this.fileWatcher = fs.watch(
        this.alertsFilePath,
        { persistent: false },
        (eventType) => {
          if (eventType === 'change' || eventType === 'rename') {
            this.readNewAlertsFromFile().catch((err) =>
              this.logger.warn(`File watcher read error: ${err.message}`),
            );
          }
        },
      );
      this.fileWatcher.on('error', (err) => {
        this.logger.warn(
          `alerts.json watcher error (${err.message}); falling back to interval reads`,
        );
      });

      this.logger.log(
        `Real-time alert tailing active on ${this.alertsFilePath}`,
      );
      this.lastStreamError = null;
    } catch (error: any) {
      this.fileModeEnabled = false;
      this.lastStreamError = error.message;
      this.logger.warn(
        `Cannot read ${this.alertsFilePath} (${error.message}); using OpenSearch polling fallback`,
      );
    }
  }

  getStreamStatus() {
    let alertsFileMtime: string | null = null;
    let alertsFileSizeBytes: number | null = null;
    try {
      const stat = fs.statSync(this.alertsFilePath);
      alertsFileMtime = stat.mtime.toISOString();
      alertsFileSizeBytes = stat.size;
    } catch {
      // Ignore if file doesn't exist or isn't readable
    }

    return {
      mode: this.fileModeEnabled ? 'file-tail' : 'opensearch-fallback',
      alertsFilePath: this.alertsFilePath,
      fileReadable: this.fileModeEnabled,
      alertsFileMtime,
      alertsFileSizeBytes,
      lastAlertAt: this.lastAlertAt,
      alertsProcessedCount: this.alertsProcessedCount,
      connectedClients: this.server?.engine?.clientsCount ?? 0,
      lastError: this.lastStreamError,
    };
  }

  @Interval(250)
  async handleRealtimeTick() {
    if (this.fileModeEnabled) {
      await this.readNewAlertsFromFile();
      return;
    }

    const now = Date.now();
    if (now - this.lastFallbackPollAt >= FALLBACK_POLL_INTERVAL_MS) {
      this.lastFallbackPollAt = now;
      await this.pollNewAlerts();
    }
  }

  private async readNewAlertsFromFile(): Promise<void> {
    if (this.isReadingFile) return;
    this.isReadingFile = true;

    try {
      const stat = await fs.promises.stat(this.alertsFilePath);

      // Handle Wazuh log rotation or truncation
      if (stat.ino !== this.fileInode || stat.size < this.fileOffset) {
        this.fileOffset = 0;
        this.fileInode = stat.ino;
        this.partialLineBuffer = '';
      }

      if (stat.size === this.fileOffset) {
        return;
      }

      const bytesToRead = stat.size - this.fileOffset;
      const buffer = Buffer.allocUnsafe(bytesToRead);
      const handle = await fs.promises.open(this.alertsFilePath, 'r');

      let bytesRead = 0;
      try {
        const result = await handle.read(
          buffer,
          0,
          bytesToRead,
          this.fileOffset,
        );
        bytesRead = result.bytesRead;
      } finally {
        await handle.close();
      }

      if (bytesRead <= 0) return;

      this.fileOffset += bytesRead;
      const chunk =
        this.partialLineBuffer + buffer.subarray(0, bytesRead).toString('utf8');
      const lines = chunk.split('\n');
      this.partialLineBuffer = lines.pop() ?? '';

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;

        try {
          const parsed = JSON.parse(line);
          const alert = this.normalizeFileAlert(parsed);
          if (alert) {
            this.emitAndProcessAlert(alert);
          }
        } catch {
          // Skip malformed lines without interrupting the stream
        }
      }
    } catch (error: any) {
      this.logger.warn(`Failed reading ${this.alertsFilePath}: ${error.message}`);
    } finally {
      this.isReadingFile = false;
    }
  }

  private normalizeFileAlert(raw: any): WazuhAlert | null {
    if (!raw || !raw.rule || !raw.timestamp) {
      return null;
    }

    const rawData = raw.data || {};
    const srcPort =
      rawData.src_port !== undefined ? Number(rawData.src_port) : undefined;
    const destPort =
      rawData.dest_port !== undefined ? Number(rawData.dest_port) : undefined;

    const alertId =
      raw.id ||
      `${raw.timestamp}-${raw.rule.id || '0'}-${rawData.src_ip || ''}-${rawData.flow_id || ''}`;

    const mitre = resolveAlertMitre(raw);

    return {
      id: String(alertId),
      timestamp: raw.timestamp,
      rule: {
        id: String(raw.rule.id ?? ''),
        level: Number(raw.rule.level ?? 0),
        description: raw.rule.description || 'Alert',
        groups: Array.isArray(raw.rule.groups) ? raw.rule.groups : [],
        ...(mitre ? { mitre } : {}),
      },
      agent: raw.agent || { id: '000', name: 'local' },
      event_type: raw.event_type || rawData.event_type,
      data: {
        ...rawData,
        src_port: Number.isNaN(srcPort) ? undefined : srcPort,
        dest_port: Number.isNaN(destPort) ? undefined : destPort,
        protocol: rawData.protocol || rawData.proto,
      },
    };
  }

  async pollNewAlerts() {
    if (this.isPolling) return;
    this.isPolling = true;

    try {
      const alerts = await this.wazuhService.fetchRecentAlerts({
        limit: 100,
      });

      if (!alerts || alerts.length === 0) return;

      // On very first run, populate seen set without broadcasting old historical alerts
      if (this.seenAlertIds.size === 0) {
        alerts.forEach((alert) => this.seenAlertIds.add(alert.id));
        return;
      }

      // Find new alerts not yet broadcasted
      const newAlerts = alerts
        .filter((alert) => !this.seenAlertIds.has(alert.id))
        .reverse();

      for (const alert of newAlerts) {
        this.emitAndProcessAlert(alert);
      }
    } catch (error: any) {
      this.lastStreamError = error.message;
      this.logger.warn(`Realtime polling skipped: ${error.message}`);
    } finally {
      this.isPolling = false;
    }
  }

  private emitAndProcessAlert(alert: WazuhAlert): void {
    if (this.seenAlertIds.has(alert.id)) {
      return;
    }

    this.seenAlertIds.add(alert.id);
    this.alertsProcessedCount += 1;
    this.lastAlertAt = new Date().toISOString();
    this.lastStreamError = null;
    if (this.seenAlertIds.size > 2000) {
      const recent = Array.from(this.seenAlertIds).slice(-1000);
      this.seenAlertIds = new Set(recent);
    }

    this.logger.log(
      `Broadcasting new real-time alert: ${alert.rule?.description || 'Alert'} (${alert.id})`,
    );

    if (this.server) {
      this.server.emit('new-alert', alert);
    }

    this.processAutoBlock(alert).catch((err) =>
      this.logger.error(`Background auto-block error: ${err.message}`),
    );
  }

  private async processAutoBlock(alert: WazuhAlert) {
    const srcIp = alert.data?.src_ip;
    const sid = Number(alert.data?.alert?.signature_id);
    if (!srcIp || !AUTO_BLOCK_SIDS.includes(sid)) {
      return;
    }

    if (this.blockingIps.has(srcIp)) {
      return;
    }
    this.blockingIps.add(srcIp);

    try {
      const isWhitelisted = await this.whitelistService.isWhitelisted(srcIp);
      if (isWhitelisted) {
        this.logger.log(`IP ${srcIp} is whitelisted, skipping auto-block`);
        return;
      }

      const isBlacklisted = await this.blacklistService.isBlacklisted(srcIp);
      if (isBlacklisted) {
        this.logger.log(
          `IP ${srcIp} is already blacklisted, skipping auto-block`,
        );
        return;
      }

      const description = alert.rule?.description || 'Unknown threat';
      let blockReason = `Auto-blocked: ${description}`;
      let threatData:
        | {
            abuseScore?: number;
            abuseCategories?: string;
            countryCode?: string;
          }
        | undefined;

      try {
        const threatInfo = await Promise.race([
          this.threatIntelService.checkIp(srcIp),
          new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
        ]);
        if (threatInfo && threatInfo.sources?.abuseipdb) {
          const abuseData = threatInfo.sources.abuseipdb;
          blockReason += ` (AbuseIPDB score: ${abuseData.score}/100, ${abuseData.totalReports} reports)`;
          threatData = {
            abuseScore: abuseData.score,
            abuseCategories: abuseData.categories.join(','),
            countryCode: threatInfo.countryCode,
          };
        } else if (threatInfo?.countryCode) {
          threatData = {
            countryCode: threatInfo.countryCode,
          };
        }
      } catch (error: any) {
        this.logger.warn(
          `Threat intel check failed for ${srcIp}: ${error.message}`,
        );
      }

      await this.blacklistService.block(
        srcIp,
        blockReason,
        BlockSource.AUTO,
        null,
        null,
        threatData,
      );
      this.logger.log(`Auto-blocked IP ${srcIp} for SID ${sid}`);
    } catch (error: any) {
      this.logger.error(
        `Auto-block failed for IP ${srcIp}: ${error.message}`,
      );
    } finally {
      this.blockingIps.delete(srcIp);
    }
  }
}
