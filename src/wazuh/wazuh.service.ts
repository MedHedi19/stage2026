import { Injectable, Logger } from '@nestjs/common';
import { HttpService } from '@nestjs/axios';
import { ConfigService } from '@nestjs/config';
import { lastValueFrom } from 'rxjs';
import * as https from 'https';
import {
  classifyAlertCategory,
  consolidateCategories,
} from '../common/alert-classifier';
import { MitreInfo, resolveAlertMitre } from '../common/mitre-mapper';

export interface WazuhAlert {
  id: string;
  timestamp: string;
  rule: {
    id: string;
    level: number;
    description: string;
    groups: string[];
    mitre?: MitreInfo;
  };
  agent: {
    id: string;
    name: string;
    ip?: string;
  };
  event_type?: string;
  data: {
    src_ip?: string;
    dest_ip?: string;
    src_port?: number;
    dest_port?: number;
    protocol?: string;
    path?: string;
    modification?: string;
    alert?: {
      signature_id?: string;
      category?: string;
      action?: string;
    };
  };
}

@Injectable()
export class WazuhService {
  private readonly logger = new Logger(WazuhService.name);
  private wazuhToken: string | null = null;
  private tokenExpiry: number | null = null;
  private readonly httpsAgent: https.Agent;

  constructor(
    private readonly httpService: HttpService,
    private readonly configService: ConfigService,
  ) {
    this.httpsAgent = new https.Agent({
      rejectUnauthorized:
        this.configService.get<string>('WAZUH_SSL_VERIFY') !== 'false',
    });
  }

  private getApiConfig() {
    const url =
      this.configService.get<string>('WAZUH_API_URL') ||
      'https://192.168.101.128:55000';
    const user =
      this.configService.get<string>('WAZUH_API_USER') || 'wazuh-wui';
    const password = this.configService.get<string>('WAZUH_API_PASSWORD') || '';
    return { url, user, password };
  }

  async getWazuhToken(): Promise<string> {
    const now = Date.now();
    const cachedToken = this.wazuhToken;
    if (cachedToken && this.tokenExpiry && now < this.tokenExpiry) {
      console.log('[Wazuh] Using cached token');
      return cachedToken;
    }

    const { url, user, password } = this.getApiConfig();
    console.log('[Wazuh] Attempting authentication to:', url);
    console.log('[Wazuh] User:', user);
    console.log('[Wazuh] Password provided:', password ? 'YES' : 'NO');
    try {
      const authHeader = Buffer.from(`${user}:${password}`).toString('base64');
      console.log('[Wazuh] Sending auth request...');
      const response = await lastValueFrom(
        this.httpService.post(
          `${url}/security/user/authenticate`,
          {},
          {
            headers: {
              Authorization: `Basic ${authHeader}`,
            },
            httpsAgent: this.httpsAgent,
            timeout: 4000,
          },
        ),
      );
      console.log('[Wazuh] Auth response status:', response.status);
      console.log('[Wazuh] Auth response data:', JSON.stringify(response.data));

      if (response.data && response.data.data && response.data.data.token) {
        const token = response.data.data.token;
        this.wazuhToken = token;
        this.tokenExpiry = Date.now() + 50 * 60 * 1000;
        console.log('[Wazuh] Token obtained successfully');
        return token;
      }
      throw new Error('Token missing in authentication payload');
    } catch (error) {
      console.log('[Wazuh] Auth error:', error.message);
      console.log('[Wazuh] Auth error code:', error.code);
      console.log('[Wazuh] Auth error stack:', error.stack);
      this.logger.error(
        `Wazuh Manager authentication failed: ${error.message}`,
        error.stack,
      );
      throw error;
    }
  }

  async getIndexerHealth(): Promise<{
    status: string;
    clusterName?: string;
    numberOfNodes?: number;
    activeShards?: number;
    latencyMs: number;
  }> {
    const start = Date.now();
    const { url, user, password } = this.getApiConfig();
    const indexerUrl = url.replace(':55000', ':9200');
    const indexerUser =
      this.configService.get<string>('WAZUH_INDEXER_USER') || user;
    const indexerPassword =
      this.configService.get<string>('WAZUH_INDEXER_PASSWORD') || password;

    const response = await lastValueFrom(
      this.httpService.get(`${indexerUrl}/_cluster/health`, {
        headers: {
          Authorization: `Basic ${Buffer.from(`${indexerUser}:${indexerPassword}`).toString('base64')}`,
        },
        httpsAgent: this.httpsAgent,
        timeout: 4000,
      }),
    );

    return {
      status: response.data?.status || 'unknown',
      clusterName: response.data?.cluster_name,
      numberOfNodes: response.data?.number_of_nodes,
      activeShards: response.data?.active_shards,
      latencyMs: Date.now() - start,
    };
  }

  async fetchAgents(): Promise<any[]> {
    console.log('[Wazuh] Fetching agents...');
    try {
      const result = await this.requestWazuh(
        '/agents?select=id,name,status,ip,version,os.name',
      );
      console.log('[Wazuh] Agents result:', JSON.stringify(result));
      if (result && result.data && result.data.affected_items) {
        console.log(
          '[Wazuh] Returning',
          result.data.affected_items.length,
          'agents',
        );
        return result.data.affected_items;
      }

      throw new Error('Wazuh agents payload is empty');
    } catch (error) {
      console.log('[Wazuh] Fetch agents error:', error.message);
      throw error;
    }
  }

  async fetchRecentAlerts(filters: {
    severity?: number;
    ip?: string;
    startDate?: string;
    endDate?: string;
    limit?: number;
    id?: string;
  }): Promise<WazuhAlert[]> {
    try {
      const { url, user, password } = this.getApiConfig();
      const indexerUrl = url.replace(':55000', ':9200');

      // Use separate credentials for OpenSearch/Elasticsearch if configured
      const indexerUser =
        this.configService.get<string>('WAZUH_INDEXER_USER') || user;
      const indexerPassword =
        this.configService.get<string>('WAZUH_INDEXER_PASSWORD') || password;

      console.log('[Wazuh] Fetching alerts from indexer:', indexerUrl);
      console.log('[Wazuh] Indexer user:', indexerUser);
      console.log('[Wazuh] Filters:', JSON.stringify(filters));

      const payload: any = {
        query: {
          bool: {
            must: [],
          },
        },
        sort: [{ timestamp: { order: 'desc' } }],
        size: filters.limit || 50,
      };

      if (filters.id) {
        if (/^\d+$/.test(filters.id)) {
          payload.query.bool.must.push({
            term: { 'rule.id': filters.id },
          });
        } else {
          payload.query.bool.must.push({
            bool: {
              should: [
                { term: { _id: filters.id } },
                { term: { id: filters.id } },
              ],
              minimum_should_match: 1,
            },
          });
        }
      }

      if (filters.severity !== undefined) {
        payload.query.bool.must.push({
          range: { 'rule.level': { gte: filters.severity } },
        });
      }

      if (filters.ip) {
        payload.query.bool.must.push({
          multi_match: {
            query: filters.ip,
            fields: ['data.src_ip', 'data.dest_ip', 'agent.ip'],
          },
        });
      }

      if (filters.startDate || filters.endDate) {
        const range: any = {};
        if (filters.startDate) range.gte = filters.startDate;
        if (filters.endDate) range.lte = filters.endDate;
        payload.query.bool.must.push({ range: { timestamp: range } });
      }

      if (payload.query.bool.must.length === 0) {
        payload.query.bool.must.push({ match_all: {} });
      }

      console.log('[Wazuh] Sending search query to Elasticsearch...');
      const response = await lastValueFrom(
        this.httpService.post(`${indexerUrl}/wazuh-alerts-*/_search`, payload, {
          headers: {
            Authorization: `Basic ${Buffer.from(`${indexerUser}:${indexerPassword}`).toString('base64')}`,
          },
          httpsAgent: this.httpsAgent,
          timeout: 10000,
        }),
      );
      console.log('[Wazuh] Elasticsearch response status:', response.status);
      console.log(
        '[Wazuh] Elasticsearch hits:',
        response.data?.hits?.total?.value,
      );

      if (response.data && response.data.hits && response.data.hits.hits) {
        this.logger.debug(
          `Returning ${response.data.hits.hits.length} alerts from OpenSearch`,
        );
        return response.data.hits.hits.map((hit) => {
          const mitre = resolveAlertMitre(hit._source);
          return {
            id: String(hit._source.id || hit._id),
            timestamp: hit._source.timestamp,
            rule: {
              ...hit._source.rule,
              ...(mitre ? { mitre } : {}),
            },
            agent: hit._source.agent,
            event_type: hit._source.event_type || hit._source.data?.event_type,
            data: hit._source.data || {},
          };
        });
      }

      throw new Error('Wazuh alerts payload is empty');
    } catch (error) {
      console.log('[Wazuh] Fetch alerts error:', error.message);
      console.log('[Wazuh] Fetch alerts error code:', error.code);
      this.logger.error(
        `Wazuh Indexer search failed: ${error.message}`,
        error.stack,
      );
      throw error;
    }
  }

  async getAlertStats(filters: {
    startDate?: string;
    endDate?: string;
  }): Promise<any> {
    const alerts = await this.fetchRecentAlerts({ ...filters, limit: 1000 });

    const totalAlerts = alerts.length;
    const severityDistribution: Record<string, number> = {};
    const attacksByType: Record<string, number> = {};
    const topSourceIps: Record<string, number> = {};
    const alertOverTime: Record<string, number> = {};

    alerts.forEach((alert) => {
      // Severity distribution
      const level = alert.rule.level;
      severityDistribution[level] = (severityDistribution[level] || 0) + 1;

      // Grouping by type — detailed classification
      const category = classifyAlertCategory(alert);
      attacksByType[category] = (attacksByType[category] || 0) + 1;

      // Top source IPs
      const src = alert.data.src_ip || 'N/A';
      if (src !== 'N/A') {
        topSourceIps[src] = (topSourceIps[src] || 0) + 1;
      }

      // Over time (grouped by hour)
      const dateStr = alert.timestamp.substring(0, 13) + ':00:00Z'; // YYYY-MM-DDTHH
      alertOverTime[dateStr] = (alertOverTime[dateStr] || 0) + 1;
    });

    // Formatting top source IPs to sorted array
    const topSourceIpsList = Object.entries(topSourceIps)
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);

    // Formatting alert volume over time to sorted array
    const overTimeList = Object.entries(alertOverTime)
      .map(([time, count]) => ({ time, count }))
      .sort((a, b) => a.time.localeCompare(b.time));

    return {
      totalAlerts,
      severityDistribution,
      attacksByType: consolidateCategories(attacksByType),
      topSourceIps: topSourceIpsList,
      alertsOverTime: overTimeList,
    };
  }

  async requestWazuh(
    endpoint: string,
    method: 'GET' | 'POST' = 'GET',
    data?: any,
  ): Promise<any> {
    try {
      const { url } = this.getApiConfig();
      console.log('[Wazuh] Request:', method, endpoint);
      const token = await this.getWazuhToken();

      const options = {
        headers: {
          Authorization: `Bearer ${token}`,
        },
        httpsAgent: this.httpsAgent,
        timeout: 10000,
      };

      const response =
        method === 'POST'
          ? await lastValueFrom(
              this.httpService.post(`${url}${endpoint}`, data, options),
            )
          : await lastValueFrom(
              this.httpService.get(`${url}${endpoint}`, options),
            );

      console.log('[Wazuh] Request successful, status:', response.status);
      return response.data;
    } catch (error) {
      console.log('[Wazuh] Request error:', error.message);
      console.log('[Wazuh] Request error code:', error.code);
      this.logger.error(
        `Wazuh API request failed [${method} ${endpoint}]: ${error.message}`,
        error.stack,
      );
      throw error;
    }
  }
}
