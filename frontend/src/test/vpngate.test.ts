import { describe, expect, it } from 'vitest';

import {
  buildVPNGateConfigUrl,
  filterVPNGateNodes,
  formatSpeedMbps,
} from '@/utils/vpngate';
import type { VPNGateNode } from '@/api/queries/useVPNGate';

function makeNode(partial: Partial<VPNGateNode>): VPNGateNode {
  return {
    id: 'n1',
    hostname: 'vpn-jp-1',
    ip: '1.2.3.4',
    remote_host: '1.2.3.4',
    remote_port: 443,
    proto: 'tcp',
    score: 1000,
    ping: 30,
    speed: 50_000_000,
    country_long: 'Japan',
    country_short: 'JP',
    country_cn: '日本',
    sessions: 12,
    probe_status: 'available',
    probe_error: '',
    latency_ms: 48,
    last_tested_at: 1700000000,
    active: false,
    favorite: false,
    owner: 'NTT Communications',
    asn: 'AS4713',
    as_name: 'NTT',
    location: 'Japan · Tokyo',
    geo_country_short: 'JP',
    ip_type: 'residential',
    quality: 'normal',
    is_proxy: false,
    is_hosting: false,
    is_mobile: false,
    ip_type_reason: 'asn_isp',
    ip_type_confidence: 'medium',
    ip_type_sources: ['ipquery.io', 'ipverse/as-ip-blocks'],
    config_file: 'n1.ovpn',
    ...partial,
  };
}

describe('VPNGate 前端筛选与格式化工具', () => {
  const sampleNodes: VPNGateNode[] = [
    makeNode({ id: 'jp-res', hostname: 'jp-home', country_short: 'JP', country_cn: '日本', ip_type: 'residential', probe_status: 'available', favorite: true }),
    makeNode({ id: 'us-host', hostname: 'us-cloud', ip: '8.8.4.4', country_short: 'US', country_cn: '美国', owner: 'CloudHosting Inc', ip_type: 'hosting', probe_status: 'failed', favorite: false }),
    makeNode({ id: 'kr-mob', hostname: 'kr-5g', ip: '2.2.2.2', country_short: 'KR', country_cn: '韩国', ip_type: 'mobile', probe_status: 'pending', favorite: false }),
  ];

  it('按关键词匹配主机名、IP、国家及运营商', () => {
    const byOwner = filterVPNGateNodes(sampleNodes, { search: 'cloudhosting', country: '', status: '', ipType: '', onlyFavorites: false });
    expect(byOwner.map((n) => n.id)).toEqual(['us-host']);

    const byCountryCN = filterVPNGateNodes(sampleNodes, { search: '韩国', country: '', status: '', ipType: '', onlyFavorites: false });
    expect(byCountryCN.map((n) => n.id)).toEqual(['kr-mob']);
  });

  it('按国家、探测状态、IP 类型和收藏条件组合过滤', () => {
    const residential = filterVPNGateNodes(sampleNodes, { search: '', country: '', status: '', ipType: 'residential', onlyFavorites: false });
    expect(residential.map((n) => n.id)).toEqual(['jp-res', 'kr-mob']);

    const favs = filterVPNGateNodes(sampleNodes, { search: '', country: '', status: '', ipType: '', onlyFavorites: true });
    expect(favs.map((n) => n.id)).toEqual(['jp-res']);

    const failedUS = filterVPNGateNodes(sampleNodes, { search: '', country: 'US', status: 'failed', ipType: 'hosting', onlyFavorites: false });
    expect(failedUS.map((n) => n.id)).toEqual(['us-host']);
  });

  it('正确格式化节点带宽并构造配置文件下载 URL', () => {
    expect(formatSpeedMbps(50_000_000)).toBe('50.0 Mbps');
    expect(formatSpeedMbps(0)).toBe('-');
    expect(buildVPNGateConfigUrl('vpn/node 1', '/')).toBe('/panel/api/vpngate/config/vpn%2Fnode%201');
    expect(buildVPNGateConfigUrl('node1', '/secret/')).toBe('/secret/panel/api/vpngate/config/node1');
  });
});
