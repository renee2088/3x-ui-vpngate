import { useCallback, useEffect, useMemo, useState } from 'react';
import type { Key } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Col,
  ConfigProvider,
  Descriptions,
  Divider,
  Drawer,
  Empty,
  Form,
  Input,
  InputNumber,
  Layout,
  Radio,
  Row,
  Select,
  Space,
  Spin,
  Statistic,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  ApiOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  CopyOutlined,
  DisconnectOutlined,
  DownloadOutlined,
  FileTextOutlined,
  GlobalOutlined,
  LinkOutlined,
  MedicineBoxOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
  StarFilled,
  StarOutlined,
  SyncOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';

import { useTheme } from '@/hooks/useTheme';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import AppSidebar from '@/components/AppSidebar';
import TmsBanner from '@/components/TmsBanner';
import { setMessageInstance } from '@/utils/messageBus';
import {
  useVPNGateGatewayStatusQuery,
  useVPNGateLogsQuery,
  useVPNGateMutations,
  useVPNGateSnapshotQuery,
} from '@/api/queries/useVPNGate';
import {
  buildVPNGateConfigUrl,
  filterVPNGateNodes,
  formatSpeedMbps,
} from '@/utils/vpngate';
import type {
  VPNGateConfig,
  VPNGateNode,
  XraySyncPayload,
} from '@/api/queries/useVPNGate';
import './VPNGatePage.css';

const { Text } = Typography;

/** 常见 VPNGate 国家代码快速选择项 */
const COMMON_COUNTRIES = [
  { value: 'JP', label: 'JP · 日本' },
  { value: 'KR', label: 'KR · 韩国' },
  { value: 'US', label: 'US · 美国' },
  { value: 'TH', label: 'TH · 泰国' },
  { value: 'VN', label: 'VN · 越南' },
  { value: 'ID', label: 'ID · 印度尼西亚' },
  { value: 'SG', label: 'SG · 新加坡' },
  { value: 'TW', label: 'TW · 台湾' },
  { value: 'HK', label: 'HK · 香港' },
  { value: 'RU', label: 'RU · 俄罗斯' },
  { value: 'GB', label: 'GB · 英国' },
  { value: 'DE', label: 'DE · 德国' },
  { value: 'FR', label: 'FR · 法国' },
  { value: 'CA', label: 'CA · 加拿大' },
  { value: 'AU', label: 'AU · 澳大利亚' },
  { value: 'NL', label: 'NL · 荷兰' },
  { value: 'IN', label: 'IN · 印度' },
  { value: 'MY', label: 'MY · 马来西亚' },
  { value: 'BR', label: 'BR · 巴西' },
];

/** 格式化 IP 类型标签 */
function renderIPTypeTag(ipType?: string) {
  switch (ipType) {
    case 'residential':
      return <Tag color="green">疑似住宅 IP</Tag>;
    case 'mobile':
      return <Tag color="cyan">移动网络</Tag>;
    case 'hosting':
      return <Tag color="orange">机房 IP</Tag>;
    default:
      return <Tag color="default">未确认</Tag>;
  }
}

/** 格式化探测状态徽标 */
function renderProbeStatus(status: string, active: boolean) {
  if (active) {
    return <Tag color="success" icon={<CheckCircleOutlined />}>已连接</Tag>;
  }
  switch (status) {
    case 'available':
      return <Tag color="blue">可用</Tag>;
    case 'testing':
      return <Tag color="processing" icon={<SyncOutlined spin />}>测速中</Tag>;
    case 'failed':
      return <Tag color="error">不可用</Tag>;
    default:
      return <Tag color="default">待检测</Tag>;
  }
}

export default function VPNGatePage() {
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const { isMobile } = useMediaQuery();
  const [messageApi, messageContextHolder] = message.useMessage();
  useEffect(() => { setMessageInstance(messageApi); }, [messageApi]);

  const [activeTab, setActiveTab] = useState('nodes');

  // 核心数据查询
  const snapshotQuery = useVPNGateSnapshotQuery();
  const gatewayQuery = useVPNGateGatewayStatusQuery(activeTab === 'diagnostics');
  const logsQuery = useVPNGateLogsQuery(activeTab === 'logs');
  const mutations = useVPNGateMutations();

  const overview = snapshotQuery.data;
  const nodes = useMemo(() => overview?.nodes ?? [], [overview]);
  const state = overview?.state;
  const config = overview?.config;
  const xraySync = overview?.xray_sync;
  const inboundTags = useMemo(() => overview?.inbound_tags ?? [], [overview]);

  // 节点筛选与多选状态
  const [searchText, setSearchText] = useState('');
  const [countryFilter, setCountryFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [ipTypeFilter, setIpTypeFilter] = useState('');
  const [onlyFavorites, setOnlyFavorites] = useState(false);
  const [selectedRowKeys, setSelectedRowKeys] = useState<Key[]>([]);
  const [detailNode, setDetailNode] = useState<VPNGateNode | null>(null);
  const [connectingId, setConnectingId] = useState('');
  const [testingId, setTestingId] = useState('');

  // 日志筛选
  const [logLevelFilter, setLogLevelFilter] = useState('ALL');
  const [logSearch, setLogSearch] = useState('');

  // 表单状态：配置表单 & Xray 联动表单
  const [settingsForm] = Form.useForm<VPNGateConfig>();
  const [xrayForm] = Form.useForm<{
    tag: string;
    protocol: 'socks' | 'http';
    routeMode: 'outbound_only' | 'inbounds' | 'route_all';
    inbound_tags: string[];
  }>();
  const [settingsInitialized, setSettingsInitialized] = useState(false);
  const [xrayFormInitialized, setXrayFormInitialized] = useState(false);

  useEffect(() => {
    if (config && !settingsInitialized) {
      settingsForm.setFieldsValue(config);
      setSettingsInitialized(true);
    }
  }, [config, settingsForm, settingsInitialized]);

  useEffect(() => {
    if (xraySync && !xrayFormInitialized) {
      let routeMode: 'outbound_only' | 'inbounds' | 'route_all' = 'outbound_only';
      if (xraySync.inbound_tags && xraySync.inbound_tags.length > 0) {
        routeMode = 'inbounds';
      } else if (xraySync.route_all) {
        routeMode = 'route_all';
      }
      xrayForm.setFieldsValue({
        tag: xraySync.tag || 'vpngate-proxy',
        protocol: xraySync.protocol === 'http' ? 'http' : 'socks',
        routeMode,
        inbound_tags: xraySync.inbound_tags ?? [],
      });
      setXrayFormInitialized(true);
    }
  }, [xraySync, xrayForm, xrayFormInitialized]);

  // 可选国家列表（动态汇总当前节点 + 常见列表）
  const availableCountries = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of COMMON_COUNTRIES) {
      map.set(c.value, c.label);
    }
    for (const n of nodes) {
      if (n.country_short && !map.has(n.country_short)) {
        map.set(n.country_short, `${n.country_short} · ${n.country_cn || n.country_long}`);
      }
    }
    return Array.from(map.entries()).map(([value, label]) => ({ value, label }));
  }, [nodes]);

  const filteredNodes = useMemo(
    () =>
      filterVPNGateNodes(nodes, {
        search: searchText,
        country: countryFilter,
        status: statusFilter,
        ipType: ipTypeFilter,
        onlyFavorites,
      }),
    [nodes, searchText, countryFilter, statusFilter, ipTypeFilter, onlyFavorites],
  );

  const activeNode = useMemo(
    () => nodes.find((n) => n.active) ?? null,
    [nodes],
  );

  const filteredLogs = useMemo(() => {
    const raw = logsQuery.data ?? [];
    const q = logSearch.trim().toLowerCase();
    return [...raw]
      .reverse()
      .filter((entry) => {
        if (logLevelFilter !== 'ALL' && entry.level !== logLevelFilter) return false;
        if (q && !`${entry.module} ${entry.message}`.toLowerCase().includes(q)) return false;
        return true;
      });
  }, [logsQuery.data, logLevelFilter, logSearch]);

  const copyText = useCallback(async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      messageApi.success(`已复制 ${label}`);
    } catch {
      messageApi.warning('剪贴板复制失败，请手动选中复制');
    }
  }, [messageApi]);

  const onConnect = useCallback(async (node: VPNGateNode) => {
    setConnectingId(node.id);
    try {
      const res = await mutations.connectNode(node.id);
      if (res?.success) {
        messageApi.success(res.obj?.message || `已连接节点 ${node.hostname}`);
      }
    } finally {
      setConnectingId('');
    }
  }, [mutations, messageApi]);

  const onDisconnect = useCallback(async () => {
    const res = await mutations.disconnect();
    if (res?.success) {
      messageApi.success('已断开当前 VPNGate 隧道');
    }
  }, [mutations, messageApi]);

  const onTestSingle = useCallback(async (node: VPNGateNode) => {
    setTestingId(node.id);
    try {
      const res = await mutations.testNode(node.id);
      if (res?.success && res.obj?.node) {
        const tested = res.obj.node;
        if (tested.probe_status === 'available') {
          messageApi.success(`节点 ${tested.hostname} 可用，实测延迟 ${tested.latency_ms} ms`);
        } else {
          messageApi.warning(`节点 ${tested.hostname} 不可用：${tested.probe_error || '握手超时'}`);
        }
      }
    } finally {
      setTestingId('');
    }
  }, [mutations, messageApi]);

  const onBatchTest = useCallback(async () => {
    const ids = selectedRowKeys.map(String);
    if (ids.length === 0) {
      messageApi.info('请先勾选至少一个待复测节点');
      return;
    }
    const res = await mutations.testMultipleNodes(ids);
    if (res?.success) {
      messageApi.success(res.obj?.message || `已启动 ${ids.length} 个节点的后台复测`);
      setSelectedRowKeys([]);
    }
  }, [selectedRowKeys, mutations, messageApi]);

  const onRefreshNodes = useCallback(async () => {
    const res = await mutations.refreshNodes();
    if (res?.success) {
      messageApi.success(res.obj?.message || '已触发后台节点订阅更新与测速');
    }
  }, [mutations, messageApi]);

  const onTestProxy = useCallback(async () => {
    const res = await mutations.testProxy();
    if (res?.success && res.obj) {
      if (res.obj.ok) {
        messageApi.success(`出口连通正常：${res.obj.ip}（延迟 ${res.obj.latency_ms} ms）`);
      } else {
        messageApi.error(res.obj.error || '出口连通性测试失败');
      }
    }
  }, [mutations, messageApi]);

  const onToggleFavorite = useCallback(async (node: VPNGateNode) => {
    const res = await mutations.toggleFavorite(node.id);
    if (res?.success && res.obj?.message) {
      messageApi.info(res.obj.message);
    }
  }, [mutations, messageApi]);

  const onSaveSettings = useCallback(async (values: VPNGateConfig) => {
    const payload: VPNGateConfig = {
      ...(config ?? values),
      ...values,
      favorite_node_ids: config?.favorite_node_ids ?? [],
    };
    const res = await mutations.updateSettings(payload);
    if (res?.success) {
      messageApi.success(res.obj?.message || 'VPNGate 配置已保存并生效');
      if (res.obj?.config) {
        settingsForm.setFieldsValue(res.obj.config);
      }
    }
  }, [config, mutations, messageApi, settingsForm]);

  const onSyncXray = useCallback(async () => {
    const vals = await xrayForm.validateFields();
    const payload: XraySyncPayload = {
      tag: (vals.tag || 'vpngate-proxy').trim(),
      protocol: vals.protocol || 'socks',
      inbound_tags: vals.routeMode === 'inbounds' ? vals.inbound_tags ?? [] : [],
      route_all: vals.routeMode === 'route_all',
    };
    const res = await mutations.syncXrayOutbound(payload);
    if (res?.success) {
      messageApi.success(res.obj?.message || '已同步至 Xray 出站并触发重载');
    }
  }, [xrayForm, mutations, messageApi]);

  const onRemoveXray = useCallback(async () => {
    const tag = xrayForm.getFieldValue('tag') || xraySync?.tag || 'vpngate-proxy';
    const res = await mutations.removeXrayOutbound(tag);
    if (res?.success) {
      messageApi.success(res.obj?.message || '已从 Xray 中移除 VPNGate 出站');
    }
  }, [xrayForm, xraySync, mutations, messageApi]);

  const nodeColumns: ColumnsType<VPNGateNode> = useMemo(() => [
    {
      title: '',
      key: 'fav',
      width: 44,
      align: 'center',
      render: (_, record) => (
        <Button
          type="text"
          size="small"
          aria-label={record.favorite ? '取消收藏' : '收藏节点'}
          icon={record.favorite ? <StarFilled style={{ color: '#faad14' }} /> : <StarOutlined />}
          onClick={() => void onToggleFavorite(record)}
        />
      ),
    },
    {
      title: '国家 / 地区',
      key: 'country',
      width: 130,
      render: (_, record) => (
        <Space size={4}>
          <Tag>{record.country_short || '--'}</Tag>
          <span>{record.country_cn || record.country_long}</span>
        </Space>
      ),
    },
    {
      title: '节点与入口地址',
      key: 'node',
      render: (_, record) => (
        <div>
          <Button type="link" size="small" style={{ padding: 0, fontWeight: 600 }} onClick={() => setDetailNode(record)}>
            {record.hostname || record.id}
          </Button>
          <div className="vpngate-mono" style={{ opacity: 0.75 }}>
            {record.remote_host}:{record.remote_port} ({record.proto || 'ovpn'})
          </div>
        </div>
      ),
    },
    {
      title: '状态',
      key: 'status',
      width: 105,
      render: (_, record) => (
        <Tooltip title={record.probe_error || undefined}>
          {renderProbeStatus(record.probe_status, record.active)}
        </Tooltip>
      ),
    },
    {
      title: '实测延迟',
      key: 'latency',
      width: 96,
      render: (_, record) =>
        record.latency_ms > 0 ? (
          <Tag color={record.latency_ms < 150 ? 'green' : record.latency_ms < 350 ? 'gold' : 'volcano'}>
            {record.latency_ms} ms
          </Tag>
        ) : (
          <Text type="secondary">{record.ping > 0 ? `~${record.ping} ms` : '-'}</Text>
        ),
    },
    {
      title: 'IP 类型 / 运营商',
      key: 'ipType',
      width: 220,
      render: (_, record) => (
        <div>
          {renderIPTypeTag(record.ip_type)}
          <div style={{ fontSize: 12, opacity: 0.78, marginTop: 2 }}>
            {record.owner || record.asn || '-'}
          </div>
        </div>
      ),
    },
    {
      title: '带宽 / 会话',
      key: 'speed',
      width: 120,
      responsive: ['lg'],
      render: (_, record) => (
        <div style={{ fontSize: 12 }}>
          <div>{formatSpeedMbps(record.speed)}</div>
          <Text type="secondary">{record.sessions} 会话</Text>
        </div>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 210,
      fixed: isMobile ? undefined : 'right',
      render: (_, record) => (
        <Space size={4}>
          {record.active ? (
            <Button size="small" danger icon={<DisconnectOutlined />} loading={mutations.pending.disconnect} onClick={() => void onDisconnect()}>
              断开
            </Button>
          ) : (
            <Button
              size="small"
              type="primary"
              icon={<PlayCircleOutlined />}
              loading={connectingId === record.id}
              onClick={() => void onConnect(record)}
            >
              连接
            </Button>
          )}
          <Button
            size="small"
            icon={<ThunderboltOutlined />}
            loading={testingId === record.id}
            onClick={() => void onTestSingle(record)}
          >
            复测
          </Button>
          <Tooltip title="下载 .ovpn 配置">
            <Button
              size="small"
              icon={<DownloadOutlined />}
              href={buildVPNGateConfigUrl(record.id)}
              target="_blank"
            />
          </Tooltip>
        </Space>
      ),
    },
  ], [connectingId, isMobile, mutations.pending.disconnect, onConnect, onDisconnect, onTestSingle, onToggleFavorite, testingId]);

  const pageClass = useMemo(() => {
    const classes = ['vpngate-page'];
    if (isDark) classes.push('is-dark');
    if (isUltra) classes.push('is-ultra');
    return classes.join(' ');
  }, [isDark, isUltra]);

  const localProxyAddr = state
    ? `${state.local_proxy_host}:${state.local_proxy_port}`
    : '127.0.0.1:7928';

  const watchRoutingMode = Form.useWatch('routing_mode', settingsForm);
  const watchXrayRouteMode = Form.useWatch('routeMode', xrayForm);

  return (
    <ConfigProvider theme={antdThemeConfig}>
      {messageContextHolder}
      <Layout className={pageClass}>
        <AppSidebar />

        <Layout className="content-shell">
          <Layout.Content id="content-layout" className="content-area">
            <TmsBanner />

            <Spin spinning={snapshotQuery.isLoading} delay={200} description="正在加载 VPNGate 网关状态...">
              <Row gutter={[isMobile ? 8 : 16, isMobile ? 8 : 12]}>
                {state && !state.platform_supported && state.platform_notice && (
                  <Col span={24}>
                    <Alert
                      type="warning"
                      showIcon
                      title="运行环境提示"
                      description={state.platform_notice}
                    />
                  </Col>
                )}

                {state?.mirror_freshness_warning && (
                  <Col span={24}>
                    <Alert
                      type="info"
                      showIcon
                      title={state.mirror_freshness_warning}
                    />
                  </Col>
                )}

                {/* 顶部 4 格核心状态总览 */}
                <Col span={24}>
                  <Card size="small" className="summary-card">
                    <Row gutter={[16, 12]}>
                      <Col xs={24} sm={12} lg={6}>
                        <Statistic
                          title="当前隧道节点"
                          value={activeNode ? `${activeNode.country_cn || activeNode.country_short} · ${activeNode.hostname}` : (state?.is_connecting ? '正在连接...' : '未连接')}
                          prefix={state?.tunnel_ready ? <CheckCircleOutlined style={{ color: 'var(--ant-color-success)' }} /> : <SafetyCertificateOutlined />}
                          styles={{ content: { fontSize: 16 } }}
                        />
                        <div style={{ marginTop: 6 }}>
                          <Space size={6}>
                            <Tag color={state?.tunnel_ready ? 'green' : 'default'}>
                              {state?.active_node_latency || '未连接'}
                            </Tag>
                            {activeNode && (
                              <Button size="small" danger type="link" style={{ padding: 0 }} onClick={() => void onDisconnect()}>
                                断开连接
                              </Button>
                            )}
                          </Space>
                        </div>
                      </Col>

                      <Col xs={24} sm={12} lg={6}>
                        <Statistic
                          title="实测代理出口 IP"
                          value={state?.proxy_ip && state.proxy_ip !== '-' ? state.proxy_ip : '-'}
                          prefix={<GlobalOutlined />}
                          styles={{ content: { fontSize: 16 } }}
                        />
                        <div style={{ marginTop: 6 }}>
                          <Space size={6} wrap>
                            {state?.proxy_exit_info && renderIPTypeTag(state.proxy_exit_info.ip_type)}
                            {state && state.proxy_latency_ms > 0 && <Tag color="blue">{state.proxy_latency_ms} ms</Tag>}
                            <Button
                              size="small"
                              type="link"
                              style={{ padding: 0 }}
                              loading={mutations.pending.testProxy}
                              onClick={() => void onTestProxy()}
                            >
                              实测出口
                            </Button>
                          </Space>
                        </div>
                      </Col>

                      <Col xs={24} sm={12} lg={6}>
                        <Statistic
                          title="本地 HTTP / SOCKS5 代理"
                          value={localProxyAddr}
                          prefix={<ApiOutlined style={{ color: state?.proxy_running ? 'var(--ant-color-success)' : 'var(--ant-color-error)' }} />}
                          styles={{ content: { fontSize: 16 } }}
                        />
                        <div style={{ marginTop: 6 }}>
                          <Space size={6}>
                            <Tooltip title={!state?.proxy_running ? (state?.proxy_error || '本地代理未运行') : undefined}>
                              <Tag color={state?.proxy_running ? 'green' : 'error'}>
                                {state?.proxy_running ? '监听中' : '未运行'}
                              </Tag>
                            </Tooltip>
                            {state?.proxy_auth_enabled && <Tag color="purple">已启用认证</Tag>}
                            <Button
                              size="small"
                              type="link"
                              icon={<CopyOutlined />}
                              style={{ padding: 0 }}
                              onClick={() => void copyText(`http://${localProxyAddr}`, '代理地址')}
                            >
                              复制
                            </Button>
                          </Space>
                        </div>
                      </Col>

                      <Col xs={24} sm={12} lg={6}>
                        <Statistic
                          title="节点池 / Xray 联动"
                          value={`${state?.valid_nodes ?? 0} / ${state?.total_nodes ?? 0} 可用`}
                          prefix={<ThunderboltOutlined />}
                          styles={{ content: { fontSize: 16 } }}
                        />
                        <div style={{ marginTop: 6 }}>
                          <Space size={6} wrap>
                            <Tag color={xraySync?.in_sync ? 'green' : xraySync?.synced ? 'orange' : 'default'}>
                              {xraySync?.in_sync ? `Xray 已同步 (${xraySync.tag})` : xraySync?.synced ? 'Xray 配置待更新' : 'Xray 未联动'}
                            </Tag>
                            <Text type="secondary" style={{ fontSize: 12 }}>
                              来源: {state?.last_fetch_source || '-'}
                            </Text>
                          </Space>
                        </div>
                      </Col>
                    </Row>
                  </Card>
                </Col>

                {/* 主功能区 Tabs */}
                <Col span={24}>
                  <Card size="small">
                    <Tabs
                      activeKey={activeTab}
                      onChange={setActiveTab}
                      items={[
                        {
                          key: 'nodes',
                          label: (
                            <span>
                              <GlobalOutlined /> VPNGate 节点 ({filteredNodes.length})
                            </span>
                          ),
                          children: (
                            <div>
                              <div className="vpngate-toolbar">
                                <div className="vpngate-filters">
                                  <Input.Search
                                    allowClear
                                    placeholder="搜索主机名 / IP / 国家 / 运营商"
                                    style={{ width: 240 }}
                                    value={searchText}
                                    onChange={(e) => setSearchText(e.target.value)}
                                  />
                                  <Select
                                    allowClear
                                    placeholder="按国家筛选"
                                    style={{ width: 150 }}
                                    value={countryFilter || undefined}
                                    onChange={(val) => setCountryFilter(val || '')}
                                    options={availableCountries}
                                  />
                                  <Select
                                    allowClear
                                    placeholder="节点状态"
                                    style={{ width: 120 }}
                                    value={statusFilter || undefined}
                                    onChange={(val) => setStatusFilter(val || '')}
                                    options={[
                                      { value: 'available', label: '可用' },
                                      { value: 'testing', label: '测速中' },
                                      { value: 'pending', label: '待检测' },
                                      { value: 'failed', label: '不可用' },
                                    ]}
                                  />
                                  <Select
                                    allowClear
                                    placeholder="IP 类型"
                                    style={{ width: 130 }}
                                    value={ipTypeFilter || undefined}
                                    onChange={(val) => setIpTypeFilter(val || '')}
                                    options={[
                                      { value: 'residential', label: '疑似住宅/移动' },
                                      { value: 'hosting', label: '机房 IP' },
                                      { value: 'unknown', label: '未确认' },
                                    ]}
                                  />
                                  <Space size={4}>
                                    <Switch size="small" checked={onlyFavorites} onChange={setOnlyFavorites} />
                                    <span style={{ fontSize: 13 }}>仅看收藏</span>
                                  </Space>
                                </div>

                                <div className="vpngate-actions">
                                  <Button
                                    icon={<ThunderboltOutlined />}
                                    disabled={selectedRowKeys.length === 0}
                                    loading={mutations.pending.testBatch}
                                    onClick={() => void onBatchTest()}
                                  >
                                    批量复测 ({selectedRowKeys.length})
                                  </Button>
                                  <Button
                                    type="primary"
                                    icon={<ReloadOutlined />}
                                    loading={mutations.pending.refresh}
                                    onClick={() => void onRefreshNodes()}
                                  >
                                    更新订阅并测速
                                  </Button>
                                </div>
                              </div>

                              {state?.scan_message && (
                                <div style={{ marginBottom: 10, fontSize: 12 }}>
                                  <Badge status={state.scan_phase === 'error' ? 'error' : state.scan_phase === 'ready' ? 'success' : 'processing'} text={state.scan_message} />
                                </div>
                              )}

                              <Table<VPNGateNode>
                                rowKey="id"
                                size="small"
                                columns={nodeColumns}
                                dataSource={filteredNodes}
                                scroll={{ x: 960 }}
                                pagination={{
                                  defaultPageSize: 50,
                                  showSizeChanger: true,
                                  pageSizeOptions: ['20', '50', '100'],
                                  showTotal: (total) => `共 ${total} 个节点`,
                                }}
                                rowSelection={{
                                  selectedRowKeys,
                                  onChange: (keys) => setSelectedRowKeys(keys),
                                }}
                              />
                            </div>
                          ),
                        },
                        {
                          key: 'xray',
                          label: (
                            <span>
                              <LinkOutlined /> Xray 出站联动
                            </span>
                          ),
                          children: (
                            <Row gutter={[16, 16]}>
                              <Col xs={24} lg={14}>
                                <div className="vpngate-flow-banner">
                                  <strong>融合流量链路：</strong>
                                  客户端（VLESS / VMess / Trojan / Reality） → 3x-ui 入站 → Xray Outbound (<code>{xraySync?.tag || 'vpngate-proxy'}</code>) → 本地 VPNGate 代理 (<code>{localProxyAddr}</code>) → OpenVPN <code>tun0</code> 策略路由 → 全球 VPNGate 动态出口 IP
                                </div>

                                <Form form={xrayForm} layout="vertical" onFinish={() => void onSyncXray()}>
                                  <Row gutter={12}>
                                    <Col xs={24} sm={12}>
                                      <Form.Item
                                        label="Xray 出站标签 (outboundTag)"
                                        name="tag"
                                        rules={[{ required: true, message: '请输入出站标签名' }]}
                                      >
                                        <Input placeholder="vpngate-proxy" />
                                      </Form.Item>
                                    </Col>
                                    <Col xs={24} sm={12}>
                                      <Form.Item label="代理接入协议" name="protocol">
                                        <Select
                                          options={[
                                            { value: 'socks', label: 'SOCKS5（推荐，支持远程 DNS）' },
                                            { value: 'http', label: 'HTTP / HTTPS CONNECT' },
                                          ]}
                                        />
                                      </Form.Item>
                                    </Col>
                                  </Row>

                                  <Form.Item label="Xray 路由分流策略" name="routeMode">
                                    <Radio.Group>
                                      <Space direction="vertical">
                                        <Radio value="outbound_only">仅写入 Outbound 出站（稍后在「Xray 设置」中按域名/IP 自行编排规则）</Radio>
                                        <Radio value="inbounds">绑定指定 3x-ui 入站标签，让这些入站的流量全部经由 VPNGate 落地</Radio>
                                        <Radio value="route_all">全局默认分流（所有非 API/非私网代理流量默认经由 VPNGate 出站）</Radio>
                                      </Space>
                                    </Radio.Group>
                                  </Form.Item>

                                  {watchXrayRouteMode === 'inbounds' && (
                                    <Form.Item
                                      label="选择需要走 VPNGate 出口的 3x-ui 入站标签"
                                      name="inbound_tags"
                                      rules={[{ required: true, message: '请至少选择一个入站标签' }]}
                                    >
                                      <Select
                                        mode="multiple"
                                        placeholder={inboundTags.length > 0 ? '选择已有入站标签' : '暂无可用入站，请先在入站列表创建'}
                                        options={inboundTags.map((tag) => ({ value: tag, label: tag }))}
                                      />
                                    </Form.Item>
                                  )}

                                  <Space>
                                    <Button type="primary" htmlType="submit" icon={<LinkOutlined />} loading={mutations.pending.syncXray}>
                                      一键同步至 Xray 并重载
                                    </Button>
                                    {xraySync?.synced && (
                                      <Button danger loading={mutations.pending.removeXray} onClick={() => void onRemoveXray()}>
                                        移除 Xray 出站与规则
                                      </Button>
                                    )}
                                  </Space>
                                </Form>
                              </Col>

                              <Col xs={24} lg={10}>
                                <Card size="small" title="当前 Xray 同步状态">
                                  <Descriptions column={1} size="small" bordered>
                                    <Descriptions.Item label="出站状态">
                                      {xraySync?.synced ? (
                                        xraySync.in_sync ? (
                                          <Tag color="success">已同步且端口/认证一致</Tag>
                                        ) : (
                                          <Tag color="warning">已存在，但地址/端口或认证与当前网关不一致</Tag>
                                        )
                                      ) : (
                                        <Tag>尚未配置</Tag>
                                      )}
                                    </Descriptions.Item>
                                    <Descriptions.Item label="出站标签">{xraySync?.tag || '-'}</Descriptions.Item>
                                    <Descriptions.Item label="协议 / 目标">
                                      {xraySync?.synced ? `${xraySync.protocol.toUpperCase()}://${xraySync.address}:${xraySync.port}` : '-'}
                                    </Descriptions.Item>
                                    <Descriptions.Item label="匹配路由规则数">{xraySync?.matched_rules ?? 0}</Descriptions.Item>
                                    <Descriptions.Item label="绑定入站">
                                      {xraySync?.inbound_tags?.length ? xraySync.inbound_tags.join(', ') : (xraySync?.route_all ? '全局默认分流' : '无自动规则')}
                                    </Descriptions.Item>
                                  </Descriptions>
                                </Card>
                              </Col>
                            </Row>
                          ),
                        },
                        {
                          key: 'settings',
                          label: (
                            <span>
                              <SettingOutlined /> 代理与路由设置
                            </span>
                          ),
                          children: (
                            <Form
                              form={settingsForm}
                              layout="vertical"
                              onFinish={(vals) => void onSaveSettings(vals)}
                              style={{ maxWidth: 820 }}
                            >
                              <Row gutter={16}>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="启用 VPNGate 后台维护" name="enabled" valuePropName="checked">
                                    <Switch checkedChildren="开启" unCheckedChildren="关闭" />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="发现可用节点后自动连接" name="auto_connect" valuePropName="checked">
                                    <Switch checkedChildren="开启" unCheckedChildren="关闭" />
                                  </Form.Item>
                                </Col>
                              </Row>

                              <Divider titlePlacement="left">路由与订阅策略</Divider>
                              <Row gutter={16}>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="节点切换路由模式" name="routing_mode">
                                    <Select
                                      options={[
                                        { value: 'auto', label: '自动择优与断线切换' },
                                        { value: 'fixed_region', label: '固定国家/地区' },
                                        { value: 'fixed_ip', label: '固定当前锁定节点' },
                                        { value: 'favorites', label: '仅使用收藏节点' },
                                      ]}
                                    />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="IP 出站类型过滤" name="routing_ip_type">
                                    <Select
                                      options={[
                                        { value: 'all', label: '全部类型' },
                                        { value: 'residential', label: '仅疑似住宅 / 移动 IP' },
                                        { value: 'hosting', label: '仅机房 IP' },
                                      ]}
                                    />
                                  </Form.Item>
                                </Col>
                              </Row>

                              {watchRoutingMode === 'fixed_region' && (
                                <Form.Item
                                  label="锁定国家/地区"
                                  name="force_country"
                                  rules={[{ required: true, message: '固定地区模式必须选择一个国家' }]}
                                >
                                  <Select showSearch placeholder="选择要锁定的国家" options={availableCountries} />
                                </Form.Item>
                              )}

                              {watchRoutingMode === 'fixed_ip' && (
                                <Form.Item label="锁定节点 ID" name="fixed_node_id">
                                  <Input placeholder="留空则默认锁定当前已连接节点" />
                                </Form.Item>
                              )}

                              <Form.Item
                                label="后台订阅发现国家范围（留空表示获取全部国家）"
                                name="discovery_countries"
                              >
                                <Select
                                  mode="multiple"
                                  allowClear
                                  placeholder="例如选择 JP、US、KR，可大幅加快后台探测速度"
                                  options={COMMON_COUNTRIES}
                                />
                              </Form.Item>

                              <Divider titlePlacement="left">本地 HTTP / HTTPS / SOCKS5 代理监听</Divider>
                              <Row gutter={16}>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="代理监听地址" name="proxy_host">
                                    <Input placeholder="127.0.0.1（推荐仅本机监听）" />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="代理监听端口 (1024-65535)" name="proxy_port">
                                    <InputNumber min={1024} max={65535} style={{ width: '100%' }} />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="代理认证用户名（可选）" name="proxy_user">
                                    <Input placeholder="留空则关闭本地认证" />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="代理认证密码（可选）" name="proxy_pass">
                                    <Input.Password placeholder="与用户名同时填写生效" />
                                  </Form.Item>
                                </Col>
                              </Row>

                              <Divider titlePlacement="left">高级隧道与探测参数</Divider>
                              <Row gutter={16}>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="上游代理 URL（可选，用于拉取订阅与 TCP OpenVPN）" name="upstream_proxy">
                                    <Input placeholder="http://127.0.0.1:10808 或 socks5://127.0.0.1:10808" />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={12}>
                                  <Form.Item label="隧道 DNS 服务器（经 tun0 解析防泄露）" name="tun_dns">
                                    <Input placeholder="8.8.8.8,1.1.1.1" />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={8}>
                                  <Form.Item label="并发探测数 (1-16)" name="probe_workers">
                                    <InputNumber min={1} max={16} style={{ width: '100%' }} />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={8}>
                                  <Form.Item label="策略路由表编号" name="route_table">
                                    <InputNumber min={1} max={252} style={{ width: '100%' }} />
                                  </Form.Item>
                                </Col>
                                <Col xs={24} sm={8}>
                                  <Form.Item label="策略路由优先级" name="route_priority">
                                    <InputNumber min={1} max={32765} style={{ width: '100%' }} />
                                  </Form.Item>
                                </Col>
                              </Row>

                              <Space>
                                <Button type="primary" htmlType="submit" loading={mutations.pending.settings}>
                                  保存并应用配置
                                </Button>
                                <Button onClick={() => config && settingsForm.setFieldsValue(config)}>
                                  还原修改
                                </Button>
                              </Space>
                            </Form>
                          ),
                        },
                        {
                          key: 'diagnostics',
                          label: (
                            <span>
                              <MedicineBoxOutlined /> 网关自检
                            </span>
                          ),
                          children: (
                            <div>
                              <Space style={{ marginBottom: 12 }}>
                                <Button icon={<ReloadOutlined />} loading={gatewayQuery.isFetching} onClick={() => void gatewayQuery.refetch()}>
                                  重新自检
                                </Button>
                                <Button type="primary" icon={<GlobalOutlined />} loading={mutations.pending.testProxy} onClick={() => void onTestProxy()}>
                                  测试代理真实出口 IP
                                </Button>
                              </Space>

                              <Row gutter={[16, 16]}>
                                <Col xs={24} lg={12}>
                                  <Card size="small" title="核心守护服务状态">
                                    {(gatewayQuery.data?.services ?? []).map((item) => (
                                      <div key={item.name} style={{ padding: '8px 0', borderBottom: '1px solid var(--ant-color-split)' }}>
                                        <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                                          <strong>{item.name}</strong>
                                          {item.status === 'running' ? (
                                            <Tag color="success" icon={<CheckCircleOutlined />}>正常</Tag>
                                          ) : item.status === 'warning' ? (
                                            <Tag color="warning">警告</Tag>
                                          ) : (
                                            <Tag color="error" icon={<CloseCircleOutlined />}>异常/未运行</Tag>
                                          )}
                                        </Space>
                                        <div style={{ fontSize: 12, opacity: 0.78, marginTop: 4 }}>{item.details}</div>
                                        {item.error && <div style={{ fontSize: 12, color: 'var(--ant-color-error)', marginTop: 2 }}>{item.error}</div>}
                                      </div>
                                    ))}
                                  </Card>
                                </Col>
                                <Col xs={24} lg={12}>
                                  <Card size="small" title="宿主机内核与网络环境诊断">
                                    {(gatewayQuery.data?.environment ?? []).map((item) => (
                                      <div key={item.name} style={{ padding: '8px 0', borderBottom: '1px solid var(--ant-color-split)' }}>
                                        <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                                          <strong>{item.name}</strong>
                                          {item.status === 'running' ? (
                                            <Tag color="success" icon={<CheckCircleOutlined />}>就绪</Tag>
                                          ) : item.status === 'warning' ? (
                                            <Tag color="warning">提示</Tag>
                                          ) : (
                                            <Tag color="error" icon={<CloseCircleOutlined />}>缺失</Tag>
                                          )}
                                        </Space>
                                        <div style={{ fontSize: 12, opacity: 0.78, marginTop: 4 }}>{item.details}</div>
                                        {item.error && <div style={{ fontSize: 12, color: 'var(--ant-color-warning)', marginTop: 2 }}>{item.error}</div>}
                                      </div>
                                    ))}
                                  </Card>
                                </Col>
                              </Row>
                            </div>
                          ),
                        },
                        {
                          key: 'logs',
                          label: (
                            <span>
                              <FileTextOutlined /> 运行日志
                            </span>
                          ),
                          children: (
                            <div>
                              <Space style={{ marginBottom: 12 }} wrap>
                                <Select
                                  style={{ width: 120 }}
                                  value={logLevelFilter}
                                  onChange={setLogLevelFilter}
                                  options={[
                                    { value: 'ALL', label: '全部级别' },
                                    { value: 'INFO', label: 'INFO' },
                                    { value: 'WARNING', label: 'WARNING' },
                                    { value: 'ERROR', label: 'ERROR' },
                                  ]}
                                />
                                <Input.Search
                                  allowClear
                                  placeholder="过滤日志关键词"
                                  style={{ width: 240 }}
                                  value={logSearch}
                                  onChange={(e) => setLogSearch(e.target.value)}
                                />
                                <Button icon={<ReloadOutlined />} loading={logsQuery.isFetching} onClick={() => void logsQuery.refetch()}>
                                  刷新日志
                                </Button>
                              </Space>

                              {filteredLogs.length === 0 ? (
                                <Empty description="暂无运行日志" />
                              ) : (
                                <div className="vpngate-log-list">
                                  {filteredLogs.map((entry, idx) => (
                                    <div key={`${entry.time}-${idx}`} className="vpngate-log-row">
                                      <span className="vpngate-log-time">{entry.time}</span>
                                      <Tag color={entry.level === 'ERROR' ? 'error' : entry.level === 'WARNING' ? 'warning' : 'blue'}>
                                        {entry.level}
                                      </Tag>
                                      <Tag>{entry.module}</Tag>
                                      <span style={{ wordBreak: 'break-all' }}>{entry.message}</span>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          ),
                        },
                      ]}
                    />
                  </Card>
                </Col>
              </Row>
            </Spin>
          </Layout.Content>
        </Layout>

        {/* 节点详情抽屉 */}
        <Drawer
          title={detailNode ? `${detailNode.hostname} 节点详情` : '节点详情'}
          open={detailNode !== null}
          onClose={() => setDetailNode(null)}
          size="default"
          extra={
            detailNode && (
              <Space>
                <Button
                  size="small"
                  icon={<DownloadOutlined />}
                  href={buildVPNGateConfigUrl(detailNode.id)}
                  target="_blank"
                >
                  下载 .ovpn
                </Button>
                <Button
                  size="small"
                  type="primary"
                  onClick={() => void onConnect(detailNode)}
                >
                  连接节点
                </Button>
              </Space>
            )
          }
        >
          {detailNode && (
            <Descriptions column={1} bordered size="small">
              <Descriptions.Item label="节点 ID">{detailNode.id}</Descriptions.Item>
              <Descriptions.Item label="国家 / 地区">
                {detailNode.country_short} · {detailNode.country_cn || detailNode.country_long}
              </Descriptions.Item>
              <Descriptions.Item label="入口地址">
                <span className="vpngate-mono">{detailNode.remote_host}:{detailNode.remote_port} ({detailNode.proto})</span>
              </Descriptions.Item>
              <Descriptions.Item label="探测状态">{renderProbeStatus(detailNode.probe_status, detailNode.active)}</Descriptions.Item>
              <Descriptions.Item label="实测延迟">{detailNode.latency_ms > 0 ? `${detailNode.latency_ms} ms` : '-'}</Descriptions.Item>
              <Descriptions.Item label="IP 类型">{renderIPTypeTag(detailNode.ip_type)}</Descriptions.Item>
              <Descriptions.Item label="运营商 / 归属">{detailNode.owner || '-'}</Descriptions.Item>
              <Descriptions.Item label="ASN">{detailNode.asn || '-'}</Descriptions.Item>
              <Descriptions.Item label="地理位置">{detailNode.location || '-'}</Descriptions.Item>
              <Descriptions.Item label="分类依据 / 置信度">
                {detailNode.ip_type_reason || '-'} ({detailNode.ip_type_confidence || '-'})
              </Descriptions.Item>
              <Descriptions.Item label="情报来源">
                {detailNode.ip_type_sources?.length ? detailNode.ip_type_sources.join(', ') : '-'}
              </Descriptions.Item>
              <Descriptions.Item label="上报带宽 / 会话">
                {formatSpeedMbps(detailNode.speed)} / {detailNode.sessions} 会话
              </Descriptions.Item>
              {detailNode.probe_error && (
                <Descriptions.Item label="最近探测错误">
                  <Text type="danger">{detailNode.probe_error}</Text>
                </Descriptions.Item>
              )}
            </Descriptions>
          )}
        </Drawer>
      </Layout>
    </ConfigProvider>
  );
}
