import type { VPNGateNode } from '@/api/queries/useVPNGate';

/** 格式化节点上报带宽（bps -> Mbps） */
export function formatSpeedMbps(bps: number): string {
  if (!bps || bps <= 0) return '-';
  return `${(bps / 1_000_000).toFixed(1)} Mbps`;
}

export interface VPNGateNodeFilters {
  search: string;
  country: string;
  status: string;
  ipType: string;
  onlyFavorites: boolean;
}

/** 按关键词、国家、探测状态、IP 类型和收藏条件筛选 VPNGate 节点列表 */
export function filterVPNGateNodes(
  nodes: VPNGateNode[],
  filters: VPNGateNodeFilters,
): VPNGateNode[] {
  const q = filters.search.trim().toLowerCase();
  return nodes.filter((n) => {
    if (filters.onlyFavorites && !n.favorite) return false;
    if (filters.country && n.country_short !== filters.country) return false;
    if (filters.status && n.probe_status !== filters.status) return false;
    if (filters.ipType) {
      if (filters.ipType === 'residential') {
        if (n.ip_type !== 'residential' && n.ip_type !== 'mobile') return false;
      } else if (n.ip_type !== filters.ipType) {
        return false;
      }
    }
    if (q) {
      const hay = `${n.hostname} ${n.ip} ${n.remote_host} ${n.country_cn} ${n.country_long} ${n.country_short} ${n.owner} ${n.asn}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

/** 构造 OpenVPN 配置文件下载路径（自动兼容 X_UI_BASE_PATH） */
export function buildVPNGateConfigUrl(nodeId: string, basePath?: string): string {
  const rawBase = basePath ?? ((typeof window !== 'undefined' && window.X_UI_BASE_PATH) || '/');
  const base = rawBase.replace(/\/+$/, '');
  return `${base}/panel/api/vpngate/config/${encodeURIComponent(nodeId)}`;
}
