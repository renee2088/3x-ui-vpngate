package vpngate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var reOpenVPNVersion = regexp.MustCompile(`OpenVPN\s+(\d+\.\d+)`)

// OpenVPNRunner 封装 OpenVPN 进程启动、握手监听与生命周期终止
type OpenVPNRunner struct {
	mu            sync.Mutex
	dataDir       string
	cachedVersion float64
	versionParsed bool
	processes     map[*exec.Cmd]struct{}
}

// NewOpenVPNRunner 创建 OpenVPN 运行器
func NewOpenVPNRunner(dataDir string) *OpenVPNRunner {
	return &OpenVPNRunner{
		dataDir:   dataDir,
		processes: make(map[*exec.Cmd]struct{}),
	}
}

// GetVersion 探测本机 OpenVPN 版本号（如 2.5 / 2.6）
func (r *OpenVPNRunner) GetVersion() float64 {
	r.mu.Lock()
	if r.versionParsed {
		v := r.cachedVersion
		r.mu.Unlock()
		return v
	}
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "openvpn", "--version").CombinedOutput()
	version := 2.5
	if err == nil {
		if m := reOpenVPNVersion.FindStringSubmatch(string(out)); len(m) == 2 {
			if parsed, pErr := strconv.ParseFloat(m[1], 64); pErr == nil {
				version = parsed
			}
		}
	}

	r.mu.Lock()
	r.cachedVersion = version
	r.versionParsed = true
	r.mu.Unlock()
	return version
}

// BuildCommand 构造安全的 OpenVPN 命令行参数（强制禁用脚本扩展、指定 TUN 设备、兼容 OpenVPN 2.5/2.6 加密协商及上游代理）
func (r *OpenVPNRunner) BuildCommand(configFile string, configText string, dev string, routeNoPull bool, upstreamProxy string) ([]string, string, error) {
	if dev == "" {
		dev = DefaultTunInterface
	}
	args := []string{
		"--config", configFile,
		"--dev", dev,
		"--dev-type", "tun",
		"--script-security", "1",
		"--connect-retry-max", "2",
		"--connect-timeout", "10",
		"--hand-window", "15",
		"--verb", "3",
	}
	if routeNoPull {
		args = append(args, "--route-nopull")
	}

	// OpenVPN 2.5+ 兼容旧 VPNGate 节点常用的 AES-128-CBC / AES-256-CBC 加密套件
	ver := r.GetVersion()
	if ver >= 2.5 {
		args = append(args,
			"--data-ciphers", "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC:AES-256-CBC",
			"--data-ciphers-fallback", "AES-128-CBC",
		)
	}

	// 若配置了上游代理且节点为 TCP OpenVPN，注入上游代理参数
	var authFile string
	if strings.TrimSpace(upstreamProxy) != "" && IsConfigTCP(configText) {
		pType, pHost, pPort, pUser, pPass, ok := parseUpstreamProxy(upstreamProxy)
		if ok {
			if pUser != "" {
				tmpDir := filepath.Join(r.dataDir, "tmp")
				_ = os.MkdirAll(tmpDir, 0o700)
				if f, err := os.CreateTemp(tmpDir, "proxy-auth-*.txt"); err == nil {
					authFile = f.Name()
					_ = f.Chmod(0o600)
					_, _ = f.WriteString(pUser + "\n" + pPass + "\n")
					_ = f.Close()
				}
			}
			if pType == "socks" {
				if authFile != "" {
					args = append(args, "--socks-proxy", pHost, strconv.Itoa(pPort), authFile)
				} else {
					args = append(args, "--socks-proxy", pHost, strconv.Itoa(pPort))
				}
			} else {
				if authFile != "" {
					args = append(args, "--http-proxy", pHost, strconv.Itoa(pPort), authFile, "basic")
				} else {
					args = append(args, "--http-proxy", pHost, strconv.Itoa(pPort))
				}
			}
		}
	}

	return args, authFile, nil
}

// StartAndWaitReady 启动 OpenVPN 进程并等待 "Initialization Sequence Completed"，成功时返回仍在运行的进程与耗时
func (r *OpenVPNRunner) StartAndWaitReady(
	ctx context.Context,
	configText string,
	dev string,
	upstreamProxy string,
	timeout time.Duration,
	onStage func(stage string),
) (*exec.Cmd, int, []string, error) {
	if _, err := exec.LookPath("openvpn"); err != nil {
		return nil, 0, nil, errors.New("[错误代码 2001] [ERR_OVPN_CMD_NOT_FOUND] 未找到 openvpn 可执行文件，请先安装 OpenVPN")
	}

	canonicalCfg, err := ValidateOpenVPNConfig(configText)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("OpenVPN 配置安全校验失败: %w", err)
	}

	tmpDir := filepath.Join(r.dataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, 0, nil, fmt.Errorf("创建临时配置目录失败: %w", err)
	}
	cfgFile, err := os.CreateTemp(tmpDir, fmt.Sprintf("ovpn-%s-*.conf", SafeFileName(dev)))
	if err != nil {
		return nil, 0, nil, fmt.Errorf("创建临时 OpenVPN 配置文件失败: %w", err)
	}
	cfgPath := cfgFile.Name()
	_ = cfgFile.Chmod(0o600)
	if _, err := cfgFile.WriteString(canonicalCfg); err != nil {
		_ = cfgFile.Close()
		_ = os.Remove(cfgPath)
		return nil, 0, nil, err
	}
	_ = cfgFile.Close()

	args, authFile, err := r.BuildCommand(cfgPath, canonicalCfg, dev, true, upstreamProxy)
	if err != nil {
		_ = os.Remove(cfgPath)
		return nil, 0, nil, err
	}

	cleanupTempFiles := func() {
		_ = os.Remove(cfgPath)
		if authFile != "" {
			_ = os.Remove(authFile)
		}
	}

	cmd := exec.Command("openvpn", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cleanupTempFiles()
		return nil, 0, nil, err
	}
	cmd.Stderr = cmd.Stdout

	started := time.Now()
	if err := cmd.Start(); err != nil {
		cleanupTempFiles()
		return nil, 0, nil, fmt.Errorf("启动 openvpn 进程失败: %w", err)
	}

	r.trackProcess(cmd)

	readyCh := make(chan error, 1)
	var logMu sync.Mutex
	logTail := make([]string, 0, 64)

	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
		readySignaled := false
		for scanner.Scan() {
			line := scanner.Text()
			logMu.Lock()
			if len(logTail) >= 80 {
				logTail = logTail[1:]
			}
			logTail = append(logTail, line)
			logMu.Unlock()

			lower := strings.ToLower(line)
			if !readySignaled {
				if onStage != nil {
					switch {
					case strings.Contains(lower, "attempting to establish tcp connection") || strings.Contains(lower, "udpv4 link remote"):
						onStage("正在连接节点服务器")
					case strings.Contains(lower, "tls: initial packet") || strings.Contains(lower, "verify ok"):
						onStage("正在进行 TLS 证书握手")
					case strings.Contains(lower, "push: received control message"):
						onStage("正在协商隧道 IP 与路由")
					case strings.Contains(lower, "tun/tap device") && strings.Contains(lower, "opened"):
						onStage("虚拟网卡已就绪，等待初始化完成")
					}
				}
				if strings.Contains(lower, "initialization sequence completed") {
					readySignaled = true
					readyCh <- nil
				} else if strings.Contains(lower, "auth_failed") || strings.Contains(lower, "exiting due to fatal error") {
					readySignaled = true
					readyCh <- errors.New(line)
				}
			}
		}
		if !readySignaled {
			readyCh <- errors.New("openvpn 进程在完成握手前退出")
		}
		_ = cmd.Wait()
		r.untrackProcess(cmd)
		cleanupTempFiles()
	}()

	if timeout <= 0 {
		timeout = 18 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-readyCh:
		logMu.Lock()
		tailCopy := append([]string(nil), logTail...)
		logMu.Unlock()
		if err != nil {
			r.StopProcess(cmd)
			code, diag := DiagnoseOpenVPNFailure(tailCopy)
			return nil, 0, tailCopy, fmt.Errorf("[错误代码 %d] %s", code, diag)
		}
		latency := int(time.Since(started).Milliseconds())
		if latency < 1 {
			latency = 1
		}
		return cmd, latency, tailCopy, nil
	case <-ctx.Done():
		r.StopProcess(cmd)
		return nil, 0, nil, ctx.Err()
	case <-timer.C:
		r.StopProcess(cmd)
		logMu.Lock()
		tailCopy := append([]string(nil), logTail...)
		logMu.Unlock()
		code, diag := DiagnoseOpenVPNFailure(append(tailCopy, "connection timed out"))
		return nil, 0, tailCopy, fmt.Errorf("[错误代码 %d] %s", code, diag)
	}
}

// StopProcess 优雅终止指定的 OpenVPN 子进程
func (r *OpenVPNRunner) StopProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	r.untrackProcess(cmd)
}

// StopAll 停止由本运行器启动的全部 OpenVPN 子进程
func (r *OpenVPNRunner) StopAll() {
	r.mu.Lock()
	list := make([]*exec.Cmd, 0, len(r.processes))
	for cmd := range r.processes {
		list = append(list, cmd)
	}
	r.processes = make(map[*exec.Cmd]struct{})
	r.mu.Unlock()

	for _, cmd := range list {
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
}

func (r *OpenVPNRunner) trackProcess(cmd *exec.Cmd) {
	r.mu.Lock()
	r.processes[cmd] = struct{}{}
	r.mu.Unlock()
}

func (r *OpenVPNRunner) untrackProcess(cmd *exec.Cmd) {
	r.mu.Lock()
	delete(r.processes, cmd)
	r.mu.Unlock()
}

// parseUpstreamProxy 解析上游代理 URL（支持 http/https/socks5/socks5h 及嵌入式账号密码）
func parseUpstreamProxy(raw string) (ptype, host string, port int, user, pass string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", 0, "", "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return "", "", 0, "", "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	ptype = "http"
	if strings.HasPrefix(scheme, "socks") {
		ptype = "socks"
	}
	port = 10808
	if parsed.Port() != "" {
		if p, err := strconv.Atoi(parsed.Port()); err == nil && p >= 1 && p <= 65535 {
			port = p
		}
	}
	if parsed.User != nil {
		user = parsed.User.Username()
		pass, _ = parsed.User.Password()
	}
	return ptype, parsed.Hostname(), port, user, pass, true
}
