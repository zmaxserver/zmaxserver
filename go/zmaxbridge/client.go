package zmaxbridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultIsolatorSocketPath zmax-isolatord varsayılan Unix soket yolu
const DefaultIsolatorSocketPath = "/run/zmax/isolator.sock"

var (
	tenantIDPattern   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	tenantUserPattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$`)
	forbiddenUsers    = map[string]struct{}{
		"root": {}, "daemon": {}, "bin": {}, "sys": {},
		"sync": {}, "shutdown": {}, "halt": {}, "nobody": {},
	}
)

// Client ZMax yönetim API'si ve isolator.sock JSON-RPC 2.0 ile konuşan güvenli Go istemcisi
type Client struct {
	cfg            Config
	httpClient     *http.Client
	baseURL        string
	isolatorSocket string
	mu             sync.RWMutex
	lastGen        int64
	rpcSeq         uint64
}

// NewClient yeni bir ZMax köprü istemcisi örneği oluşturur
func NewClient(cfg Config) *Client {
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.ClientContractVersion == "" {
		cfg.ClientContractVersion = "1.0"
	}

	transport := &http.Transport{
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression: false,
	}

	baseURL := "http://zmax-local"

	// Unix domain soket önceliği
	if cfg.SocketPath != "" {
		if fi, err := os.Stat(cfg.SocketPath); err == nil && (fi.Mode()&os.ModeSocket != 0) {
			transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", cfg.SocketPath)
			}
		} else if cfg.TCPAddr != "" {
			baseURL = fmt.Sprintf("http://%s", cfg.TCPAddr)
		}
	} else if cfg.TCPAddr != "" {
		baseURL = fmt.Sprintf("http://%s", cfg.TCPAddr)
	}

	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
		},
		baseURL:        baseURL,
		isolatorSocket: DefaultIsolatorSocketPath,
	}
}

// SetIsolatorSocket zmax-isolatord Unix domain soket yolunu günceller (test ve özel ortamlar için)
func (c *Client) SetIsolatorSocket(socketPath string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.TrimSpace(socketPath) != "" {
		c.isolatorSocket = socketPath
	}
}

func (c *Client) getIsolatorSocket() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.isolatorSocket != "" {
		return c.isolatorSocket
	}
	return DefaultIsolatorSocketPath
}

func (c *Client) doRequest(ctx context.Context, method, path string, body any, target any) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("zmaxbridge: istek govdesi serilestirilemedi: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	url := c.baseURL + path
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return fmt.Errorf("zmaxbridge: istek olusturulamadi: %w", err)
	}

	if c.cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIToken)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return &ErrUnavailable{Address: c.baseURL, Cause: err}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("zmaxbridge: yanit okunamadi: %w", err)
	}

	if resp.StatusCode >= 400 {
		return fmt.Errorf("zmaxbridge: sunucu hatasi (%d): %s", resp.StatusCode, string(respBytes))
	}

	if target != nil {
		if err := json.Unmarshal(respBytes, target); err != nil {
			return fmt.Errorf("zmaxbridge: yanit cozumlenemedi: %w", err)
		}
	}
	return nil
}

// CallIsolatorRPC /run/zmax/isolator.sock üzerinden satır sonu ayrılmış JSON-RPC 2.0 çağrısı yapar
func (c *Client) CallIsolatorRPC(ctx context.Context, method string, params any, target any) error {
	method = strings.TrimSpace(method)
	if method == "" {
		return errors.New("zmaxbridge: JSON-RPC metot adi bos olamaz")
	}

	sockPath := c.getIsolatorSocket()
	dialer := net.Dialer{Timeout: c.cfg.Timeout}
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return &ErrUnavailable{Address: sockPath, Cause: err}
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else if c.cfg.Timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(c.cfg.Timeout))
	}

	if params == nil {
		params = struct{}{}
	}
	reqID := atomic.AddUint64(&c.rpcSeq, 1)
	req := JsonRpcRequest{
		JsonRPC: "2.0",
		ID:      reqID,
		Method:  method,
		Params:  params,
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("zmaxbridge: JSON-RPC istegi serilestirilemedi: %w", err)
	}
	payload = append(payload, '\n')

	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("zmaxbridge: Unix soketine yazilamadi: %w", err)
	}

	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("zmaxbridge: Unix soketinden yanit okunamadi: %w", err)
	}

	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return errors.New("zmaxbridge: isolator.sock bos yanit dondu")
	}

	var rpcResp JsonRpcResponse
	if err := json.Unmarshal(trimmed, &rpcResp); err != nil {
		return fmt.Errorf("zmaxbridge: JSON-RPC yaniti cozumlenemedi: %w", err)
	}
	if rpcResp.Error != nil {
		return fmt.Errorf("zmaxbridge: RPC hatasi (%d): %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}

	if target != nil && len(rpcResp.Result) > 0 {
		if err := json.Unmarshal(rpcResp.Result, target); err != nil {
			return fmt.Errorf("zmaxbridge: RPC sonucu cozumlenemedi: %w", err)
		}
	}
	return nil
}

// ValidateTenantSpec TenantSpec sözleşme kurallarını gönderim öncesi doğrular
func ValidateTenantSpec(spec TenantSpec) error {
	if strings.TrimSpace(spec.PanelType) == "" {
		return errors.New("zmaxbridge: panel_type zorunludur")
	}
	if !tenantIDPattern.MatchString(spec.TenantID) {
		return fmt.Errorf("zmaxbridge: gecersiz tenant_id: %s", spec.TenantID)
	}
	if !tenantUserPattern.MatchString(spec.TenantUsr) || strings.Contains(spec.TenantUsr, "..") {
		return fmt.Errorf("zmaxbridge: gecersiz tenant_user: %s", spec.TenantUsr)
	}
	if _, forbidden := forbiddenUsers[strings.ToLower(spec.TenantUsr)]; forbidden {
		return fmt.Errorf("zmaxbridge: yasakli sistem kullanicisi: %s", spec.TenantUsr)
	}
	if spec.TenantUID < 1 || spec.TenantGID < 1 {
		return errors.New("zmaxbridge: tenant_uid ve tenant_gid >= 1 olmalidir")
	}
	if !strings.HasPrefix(spec.HomeDir, "/") || strings.Contains(spec.HomeDir, "..") {
		return fmt.Errorf("zmaxbridge: gecersiz home_dir: %s", spec.HomeDir)
	}
	if len(spec.Domains) == 0 {
		return errors.New("zmaxbridge: en az bir alan adi zorunludur")
	}
	for _, d := range spec.Domains {
		if strings.TrimSpace(d.Name) == "" || strings.Contains(d.Name, "..") {
			return fmt.Errorf("zmaxbridge: gecersiz alan adi: %s", d.Name)
		}
		if !strings.HasPrefix(d.DocRoot, "/") || strings.Contains(d.DocRoot, "..") {
			return fmt.Errorf("zmaxbridge: gecersiz doc_root: %s", d.DocRoot)
		}
	}
	return nil
}

// ApplyTenant Kiracı yapılandırmasını zmax-isolatord üzerine uygular (tenant.apply)
func (c *Client) ApplyTenant(ctx context.Context, spec TenantSpec) (*TenantApplyResult, error) {
	if err := ValidateTenantSpec(spec); err != nil {
		return nil, err
	}
	var res TenantApplyResult
	if err := c.CallIsolatorRPC(ctx, "tenant.apply", spec, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// RemoveTenant Kiracı izolasyonunu kaldırır (tenant.remove)
func (c *Client) RemoveTenant(ctx context.Context, tenantID string) error {
	if !tenantIDPattern.MatchString(strings.TrimSpace(tenantID)) {
		return fmt.Errorf("zmaxbridge: gecersiz tenant_id: %s", tenantID)
	}
	return c.CallIsolatorRPC(ctx, "tenant.remove", map[string]string{"tenant_id": tenantID}, nil)
}

// GetTenantStats Kiracı LVE/EP istatistiklerini döndürür (tenant.stats)
func (c *Client) GetTenantStats(ctx context.Context, tenantID, window string) (*TenantStatsResult, error) {
	if window == "" {
		window = "15dk"
	}
	params := map[string]string{"window": window}
	if strings.TrimSpace(tenantID) != "" {
		params["tenant_id"] = tenantID
	}
	var res TenantStatsResult
	if err := c.CallIsolatorRPC(ctx, "tenant.stats", params, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// GetClamAvStatus ClamAV motor ve imza veritabanı durumunu alır (clamav.status)
func (c *Client) GetClamAvStatus(ctx context.Context) (*ClamAvStatus, error) {
	var res ClamAvStatus
	if err := c.CallIsolatorRPC(ctx, "clamav.status", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// ScanClamAv Belirtilen yol için ClamAV taraması başlatır (clamav.scan)
func (c *Client) ScanClamAv(ctx context.Context, req ClamAvScanRequest) (*ClamAvScanResult, error) {
	if !strings.HasPrefix(req.Path, "/") || strings.Contains(req.Path, "..") {
		return nil, fmt.Errorf("zmaxbridge: gecersiz tarama yolu: %s", req.Path)
	}
	var res ClamAvScanResult
	if err := c.CallIsolatorRPC(ctx, "clamav.scan", req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Version ZMax sürüm ve sözleşme uyumluluk kontrolünü gerçekleştirir
func (c *Client) Version(ctx context.Context) (*VersionResponse, error) {
	var resp VersionResponse
	if err := c.doRequest(ctx, http.MethodGet, "/api/v1/version", nil, &resp); err != nil {
		return nil, err
	}

	clientMajor := strings.Split(c.cfg.ClientContractVersion, ".")[0]
	serverMajor := strings.Split(resp.ContractVersion, ".")[0]
	if clientMajor != serverMajor {
		return &resp, &ErrContractMismatch{
			ClientVersion: c.cfg.ClientContractVersion,
			ServerVersion: resp.ContractVersion,
		}
	}

	return &resp, nil
}

// Health ZMax sunucu durumunu ve mevcut generation numarasını alır
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var resp HealthResponse
	if err := c.doRequest(ctx, http.MethodGet, "/api/v1/health", nil, &resp); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.lastGen = resp.Generation
	c.mu.Unlock()
	return &resp, nil
}

// Validate TOML yapılandırmasını uygulamadan doğrular
func (c *Client) Validate(ctx context.Context, domain, tomlContent string) (*ValidateResponse, error) {
	req := ValidateRequest{
		Domain:      domain,
		TomlContent: tomlContent,
	}
	var resp ValidateResponse
	if err := c.doRequest(ctx, http.MethodPost, "/api/v1/config/validate", req, &resp); err != nil {
		return nil, err
	}
	if !resp.Valid {
		return &resp, &ErrRejected{
			File:    domain + ".toml",
			Field:   resp.ErrorField,
			Message: resp.Message,
		}
	}
	return &resp, nil
}

// Reload ZMax sunucusuna yapılandırmayı yeniden yükleme sinyali verir
func (c *Client) Reload(ctx context.Context) (*ReloadResponse, error) {
	var resp ReloadResponse
	if err := c.doRequest(ctx, http.MethodPost, "/api/v1/reload", nil, &resp); err != nil {
		return nil, err
	}
	if !resp.Ok || len(resp.Errors) > 0 {
		msg := "yeniden yukleme basarisiz"
		if len(resp.Errors) > 0 {
			msg = strings.Join(resp.Errors, "; ")
		}
		return &resp, &ErrRejected{
			File:    "vhosts",
			Message: msg,
		}
	}

	c.mu.Lock()
	c.lastGen = resp.Generation
	c.mu.Unlock()

	return &resp, nil
}

// PurgeCache Önbelleği URI, alan adı veya etiket bazlı temizler
func (c *Client) PurgeCache(ctx context.Context, req PurgeRequest) error {
	return c.doRequest(ctx, http.MethodPost, "/api/v1/cache/purge", req, nil)
}

// Status Sunucu performans ve bağlantı durumunu alır
func (c *Client) Status(ctx context.Context) (*StatusResponse, error) {
	var resp StatusResponse
	if err := c.doRequest(ctx, http.MethodGet, "/api/v1/status", nil, &resp); err != nil {
		return nil, err
	}
	if resp.MemoryUsageKB == 0 && resp.RAMMB > 0 {
		resp.MemoryUsageKB = resp.RAMMB * 1024
	}
	return &resp, nil
}
