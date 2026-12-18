import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { keys } from '@/api/queryKeys';

/** 单个公网 IP 归属与类型分类条目 */
export interface VPNGateIPInfo {
  owner: string;
  asn: string;
  as_name: string;
  location: string;
  geo_country_short: string;
  ip_type: 'residential' | 'hosting' | 'mobile' | 'unknown' | string;
  quality: string;
  is_proxy: boolean;
  is_hosting: boolean;
  is_mobile: boolean;
  ip_type_reason: string;
  ip_type_confidence: string;
  ip_type_sources: string[];
  cached_at?: number;
}

/** 单个 VPNGate 节点数据结构 */
export interface VPNGateNode {
  id: string;
  hostname: string;
  ip: string;
  remote_host: string;
  remote_port: number;
  proto: string;
  score: number;
  ping: number;
  speed: number;
  country_long: string;
  country_short: string;
  country_cn: string;
  sessions: number;
  probe_status: 'available' | 'testing' | 'pending' | 'failed' | string;
  probe_error: string;
  latency_ms: number;
  last_tested_at: number;
  active: boolean;
  favorite: boolean;
  owner: string;
  asn: string;
  as_name: string;
  location: string;
  geo_country_short: string;
  ip_type: 'residential' | 'hosting' | 'mobile' | 'unknown' | string;
  quality: string;
  is_proxy: boolean;
  is_hosting: boolean;
  is_mobile: boolean;
  ip_type_reason: string;
  ip_type_confidence: string;
  ip_type_sources: string[];
  config_file: string;
}

/** VPNGate 持久化配置 */
export interface VPNGateConfig {
  enabled: boolean;
  auto_connect: boolean;
  connection_enabled: boolean;
  proxy_host: string;
  proxy_port: number;
  proxy_user: string;
  proxy_pass: string;
  routing_mode: 'auto' | 'fixed_ip' | 'fixed_region' | 'favorites';
  force_country: string;
  routing_ip_type: 'all' | 'residential' | 'hosting';
  fixed_node_id: string;
  favorite_node_ids: string[];
  discovery_countries: string[];
  upstream_proxy: string;
  tun_dns: string;
  route_table: number;
  route_priority: number;
  probe_workers: number;
  api_source_deadline_sec: number;
  xray_outbound_tag: string;
}

/** VPNGate 运行状态 */
export interface VPNGateState {
  enabled: boolean;
  api_url: string;
  mirror_url: string;
  scan_phase: string;
  scan_message: string;
  last_fetch_status: string;
  last_fetch_source: string;
  last_fetch_at: number;
  last_check_message: string;
  mirror_freshness_warning: string;
  local_proxy: string;
  local_proxy_host: string;
  local_proxy_port: number;
  proxy_auth_enabled: boolean;
  proxy_running: boolean;
  active_openvpn_node_id: string;
  pending_node_id: string;
  is_connecting: boolean;
  tunnel_ready: boolean;
  proxy_ready: boolean;
  proxy_ok: boolean;
  proxy_ip: string;
  proxy_exit_info?: VPNGateIPInfo | null;
  proxy_latency_ms: number;
  proxy_error: string;
  active_node_latency: string;
  active_node_latency_ms: number;
  valid_nodes: number;
  total_nodes: number;
  blacklisted_nodes: number;
  revision: number;
  platform_supported: boolean;
  platform_notice: string;
}

/** Xray 出站联动状态 */
export interface VPNGateXraySyncStatus {
  synced: boolean;
  tag: string;
  protocol: string;
  address: string;
  port: number;
  auth_synced: boolean;
  in_sync: boolean;
  route_all: boolean;
  inbound_tags: string[];
  matched_rules: number;
}

/** 前端聚合总览响应 */
export interface VPNGateOverview {
  nodes: VPNGateNode[];
  state: VPNGateState;
  config: VPNGateConfig;
  revision: number;
  xray_sync: VPNGateXraySyncStatus;
  inbound_tags: string[];
}

export interface GatewayServiceItem {
  name: string;
  status: 'running' | 'stopped' | 'warning' | string;
  details: string;
  error: string;
}

export interface GatewayStatusReport {
  ok: boolean;
  services: GatewayServiceItem[];
  environment: GatewayServiceItem[];
  checked_at: number;
}

export interface VPNGateLogEntry {
  time: string;
  level: string;
  module: string;
  message: string;
}

export interface ProxyHealthResult {
  ok: boolean;
  ip: string;
  latency_ms: number;
  error?: string;
  exit_info?: VPNGateIPInfo | null;
}

export interface XraySyncPayload {
  tag: string;
  protocol: 'socks' | 'http';
  inbound_tags: string[];
  route_all: boolean;
}

const JSON_OPTS = {
  headers: { 'Content-Type': 'application/json' },
};

/** 定时轮询获取 VPNGate 节点列表、状态、配置与 Xray 联动状态 */
export function useVPNGateSnapshotQuery() {
  return useQuery({
    queryKey: keys.vpngate.snapshot(),
    queryFn: async (): Promise<VPNGateOverview> => {
      const msg = await HttpUtil.get<VPNGateOverview>('/panel/api/vpngate/snapshot', undefined, { silent: true });
      if (!msg?.success || !msg.obj) {
        throw new Error(msg?.msg || '获取 VPNGate 状态失败');
      }
      return msg.obj;
    },
    refetchInterval: 4000,
  });
}

/** 获取网关与宿主环境自检报告 */
export function useVPNGateGatewayStatusQuery(enabled: boolean) {
  return useQuery({
    queryKey: keys.vpngate.gatewayStatus(),
    queryFn: async (): Promise<GatewayStatusReport> => {
      const msg = await HttpUtil.get<GatewayStatusReport>('/panel/api/vpngate/gateway-status', undefined, { silent: true });
      if (!msg?.success || !msg.obj) {
        throw new Error(msg?.msg || '获取网关自检报告失败');
      }
      return msg.obj;
    },
    enabled,
    refetchInterval: enabled ? 8000 : false,
  });
}

/** 获取结构化网关运行日志 */
export function useVPNGateLogsQuery(enabled: boolean) {
  return useQuery({
    queryKey: keys.vpngate.logs(),
    queryFn: async (): Promise<VPNGateLogEntry[]> => {
      const msg = await HttpUtil.get<{ logs: VPNGateLogEntry[] }>('/panel/api/vpngate/logs', undefined, { silent: true });
      if (!msg?.success || !msg.obj) {
        throw new Error(msg?.msg || '获取网关日志失败');
      }
      return Array.isArray(msg.obj.logs) ? msg.obj.logs : [];
    },
    enabled,
    refetchInterval: enabled ? 6000 : false,
  });
}

/** 封装 VPNGate 所有写操作（强制 JSON 传输，兼容 3x-ui CSRF 与 axios 拦截器） */
export function useVPNGateMutations() {
  const queryClient = useQueryClient();
  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: keys.vpngate.root() });
  };

  const updateSettings = useMutation({
    mutationFn: (cfg: VPNGateConfig) =>
      HttpUtil.post<{ message: string; config: VPNGateConfig }>('/panel/api/vpngate/settings', cfg, JSON_OPTS),
    onSuccess: (msg) => { if (msg?.success) invalidateAll(); },
  });

  const refreshNodes = useMutation({
    mutationFn: (discoveryCountries?: string[]) =>
      HttpUtil.post<{ message: string; running: boolean; discovery_countries: string[] }>(
        '/panel/api/vpngate/refresh',
        discoveryCountries !== undefined ? { discovery_countries: discoveryCountries } : {},
        JSON_OPTS,
      ),
    onSuccess: (msg) => { if (msg?.success) invalidateAll(); },
  });

  const connectNode = useMutation({
    mutationFn: (id: string) =>
      HttpUtil.post<{ message: string }>('/panel/api/vpngate/connect', { id }, JSON_OPTS),
    onSuccess: () => { invalidateAll(); },
  });

  const disconnect = useMutation({
    mutationFn: () => HttpUtil.post('/panel/api/vpngate/disconnect', {}, JSON_OPTS),
    onSuccess: () => { invalidateAll(); },
  });

  const toggleFavorite = useMutation({
    mutationFn: (id: string) =>
      HttpUtil.post<{ favorite_node_ids: string[]; message: string }>('/panel/api/vpngate/favorite', { id }, JSON_OPTS),
    onSuccess: (msg) => { if (msg?.success) invalidateAll(); },
  });

  const testNode = useMutation({
    mutationFn: (id: string) =>
      HttpUtil.post<{ node: VPNGateNode }>('/panel/api/vpngate/test-node', { id }, JSON_OPTS),
    onSuccess: () => { invalidateAll(); },
  });

  const testMultipleNodes = useMutation({
    mutationFn: (ids: string[]) =>
      HttpUtil.post<{ started: boolean; count: number; message: string }>('/panel/api/vpngate/test-nodes', { ids }, JSON_OPTS),
    onSuccess: () => { invalidateAll(); },
  });

  const testProxy = useMutation({
    mutationFn: () => HttpUtil.post<ProxyHealthResult>('/panel/api/vpngate/test-proxy', {}, JSON_OPTS),
    onSuccess: () => { invalidateAll(); },
  });

  const syncXrayOutbound = useMutation({
    mutationFn: (payload: XraySyncPayload) =>
      HttpUtil.post<{ message: string; xray_sync: VPNGateXraySyncStatus }>('/panel/api/vpngate/xray/sync', payload, JSON_OPTS),
    onSuccess: (msg) => {
      if (msg?.success) {
        invalidateAll();
        void queryClient.invalidateQueries({ queryKey: keys.xray.root() });
      }
    },
  });

  const removeXrayOutbound = useMutation({
    mutationFn: (tag: string) =>
      HttpUtil.post<{ message: string; xray_sync: VPNGateXraySyncStatus }>('/panel/api/vpngate/xray/remove', { tag }, JSON_OPTS),
    onSuccess: (msg) => {
      if (msg?.success) {
        invalidateAll();
        void queryClient.invalidateQueries({ queryKey: keys.xray.root() });
      }
    },
  });

  return {
    updateSettings: (cfg: VPNGateConfig) => updateSettings.mutateAsync(cfg),
    refreshNodes: (countries?: string[]) => refreshNodes.mutateAsync(countries),
    connectNode: (id: string) => connectNode.mutateAsync(id),
    disconnect: () => disconnect.mutateAsync(),
    toggleFavorite: (id: string) => toggleFavorite.mutateAsync(id),
    testNode: (id: string) => testNode.mutateAsync(id),
    testMultipleNodes: (ids: string[]) => testMultipleNodes.mutateAsync(ids),
    testProxy: () => testProxy.mutateAsync(),
    syncXrayOutbound: (payload: XraySyncPayload) => syncXrayOutbound.mutateAsync(payload),
    removeXrayOutbound: (tag: string) => removeXrayOutbound.mutateAsync(tag),
    pending: {
      settings: updateSettings.isPending,
      refresh: refreshNodes.isPending,
      connect: connectNode.isPending,
      disconnect: disconnect.isPending,
      testNode: testNode.isPending,
      testBatch: testMultipleNodes.isPending,
      testProxy: testProxy.isPending,
      syncXray: syncXrayOutbound.isPending,
      removeXray: removeXrayOutbound.isPending,
    },
  };
}
