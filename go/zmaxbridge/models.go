package zmaxbridge

import "encoding/json"

// VersionResponse GET /api/v1/version yanıt modeli
type VersionResponse struct {
	ServerVersion     string   `json:"server_version"`
	ContractVersion   string   `json:"contract_version"`
	SupportedFeatures []string `json:"supported_features"`
}

// HealthResponse GET /api/v1/health yanıt modeli
type HealthResponse struct {
	Status          string `json:"status"`
	Generation      int64  `json:"generation"`
	ContractVersion string `json:"contract_version"`
	UptimeSec       int64  `json:"uptime_sec"`
}

// ValidateRequest POST /api/v1/config/validate istek modeli
type ValidateRequest struct {
	Domain      string `json:"domain"`
	TomlContent string `json:"toml_content"`
}

// ValidateResponse POST /api/v1/config/validate yanıt modeli
type ValidateResponse struct {
	Valid      bool   `json:"valid"`
	ErrorLine  int    `json:"error_line,omitempty"`
	ErrorField string `json:"error_field,omitempty"`
	Message    string `json:"message,omitempty"`
}

// ReloadResponse POST /api/v1/reload yanıt modeli
type ReloadResponse struct {
	Ok           bool     `json:"ok"`
	Generation   int64    `json:"generation"`
	VhostsLoaded int      `json:"vhosts_loaded"`
	Errors       []string `json:"errors"`
}

// PurgeRequest POST /api/v1/cache/purge istek modeli
type PurgeRequest struct {
	Domain string   `json:"domain,omitempty"`
	URI    string   `json:"uri,omitempty"`
	Tags   []string `json:"tags,omitempty"`
}

// StatusResponse GET /api/v1/status yanıt modeli
type StatusResponse struct {
	ActiveConns   int64  `json:"active_connections"`
	TotalRequests int64  `json:"total_requests"`
	MemoryUsageKB uint64 `json:"memory_usage_kb"`
	// RAMMB sunucunun gönderdiği süreç belleği (MB); memory_usage_kb gelmezse buradan türetilir.
	RAMMB uint64 `json:"ram_mb"`
}

// TenantDomain Kiracıya bağlı tekil alan adı ve belge kökü tanımı
type TenantDomain struct {
	Name       string   `json:"name"`
	DocRoot    string   `json:"doc_root"`
	Aliases    []string `json:"aliases,omitempty"`
	PhpSapi    string   `json:"php_sapi,omitempty"`
	PhpVersion string   `json:"php_version,omitempty"`
	SslEnabled bool     `json:"ssl_enabled,omitempty"`
}

// DbIsolationConfig Kiracı veritabanı izolasyonu ve DB Governor ayarları
type DbIsolationConfig struct {
	Mode            string `json:"mode,omitempty"`
	MaxConnections  int    `json:"max_connections,omitempty"`
	MaxQueryTimeSec int    `json:"max_query_time_sec,omitempty"`
	Window1sCpuMs   int    `json:"window_1s_cpu_ms,omitempty"`
	Window1mCpuMs   int    `json:"window_1m_cpu_ms,omitempty"`
}

// EgressIsolationConfig Kiracı giden ağ (egress) ve SMTP kalkanı ayarları
type EgressIsolationConfig struct {
	Mode               string `json:"mode,omitempty"`
	BlockSmtpPorts     bool   `json:"block_smtp_ports"`
	AllowOutboundPorts []int  `json:"allow_outbound_ports,omitempty"`
}

// AppIsolationConfig Kiracı izole uygulama (Node.js/Python/Ruby) ayarları
type AppIsolationConfig struct {
	Enabled bool   `json:"enabled"`
	Runtime string `json:"runtime,omitempty"`
	Entry   string `json:"entry,omitempty"`
	Port    int    `json:"port,omitempty"`
	Socket  string `json:"socket,omitempty"`
}

// IsolationLimits Kiracı LVE, CageFS, EP 508, DB Governor ve Egress kaynak limitleri
type IsolationLimits struct {
	Enabled             bool                   `json:"enabled"`
	Profile             string                 `json:"profile,omitempty"`
	CpuQuotaPercent     int                    `json:"cpu_quota_percent,omitempty"`
	MemHighMB           int                    `json:"mem_high_mb,omitempty"`
	MemMaxMB            int                    `json:"mem_max_mb,omitempty"`
	MemSwapMaxMB        int                    `json:"mem_swap_max_mb,omitempty"`
	IoReadBps           int64                  `json:"io_read_bps,omitempty"`
	IoWriteBps          int64                  `json:"io_write_bps,omitempty"`
	IopsMax             int                    `json:"iops_max,omitempty"`
	NprocMax            int                    `json:"nproc_max,omitempty"`
	EntryProcesses      int                    `json:"entry_processes,omitempty"`
	EpQueueTimeoutMs    int                    `json:"ep_queue_timeout_ms,omitempty"`
	EpStatusCode        int                    `json:"ep_status_code,omitempty"`
	CageMode            string                 `json:"cage_mode,omitempty"`
	CliAllowlist        []string               `json:"cli_allowlist,omitempty"`
	SnuffleupagusMode   string                 `json:"snuffleupagus_mode,omitempty"`
	SnuffleupagusProf   string                 `json:"snuffleupagus_profile,omitempty"`
	RedisIsolatedSocket *string                `json:"redis_isolated_socket,omitempty"`
	DbMode              string                 `json:"db_mode,omitempty"`
	DbMaxConnections    int                    `json:"db_max_connections,omitempty"`
	DbMaxQueryTimeSec   int                    `json:"db_max_query_time_sec,omitempty"`
	EgressMode          string                 `json:"egress_mode,omitempty"`
	BlockSmtpPorts      bool                   `json:"block_smtp_ports"`
	AllowOutboundPorts  []int                  `json:"allow_outbound_ports,omitempty"`
	Db                  *DbIsolationConfig     `json:"db,omitempty"`
	Egress              *EgressIsolationConfig `json:"egress,omitempty"`
	App                 *AppIsolationConfig    `json:"app,omitempty"`
}

// DefaultIsolationLimits Standart barındırma profili için önerilen varsayılan limitleri döner
func DefaultIsolationLimits() IsolationLimits {
	return IsolationLimits{
		Enabled:            true,
		Profile:            "standard",
		CpuQuotaPercent:    100,
		MemHighMB:          768,
		MemMaxMB:           1024,
		MemSwapMaxMB:       0,
		IoReadBps:          52428800,
		IoWriteBps:         26214400,
		IopsMax:            2000,
		NprocMax:           64,
		EntryProcesses:     20,
		EpQueueTimeoutMs:   1500,
		EpStatusCode:       508,
		CageMode:           "systemd_landlock",
		SnuffleupagusMode:  "off",
		SnuffleupagusProf:  "wordpress",
		DbMode:             "shared_governed",
		DbMaxConnections:   25,
		DbMaxQueryTimeSec:  15,
		EgressMode:         "restricted",
		BlockSmtpPorts:     true,
		AllowOutboundPorts: []int{80, 443},
	}
}

// TenantSpec Evrensel çoklu panel adaptörleri ile zmax-isolatord arasındaki kiracı sözleşmesi
type TenantSpec struct {
	PanelType string          `json:"panel_type"`
	TenantID  string          `json:"tenant_id"`
	TenantUsr string          `json:"tenant_user"`
	TenantUID int             `json:"tenant_uid"`
	TenantGID int             `json:"tenant_gid"`
	HomeDir   string          `json:"home_dir"`
	Domains   []TenantDomain  `json:"domains"`
	Limits    IsolationLimits `json:"limits"`
	DbUsers   []string        `json:"db_users,omitempty"`
}

// ClamAvStatus zmax-isolatord clamav.status JSON-RPC 2.0 yanıt modeli
type ClamAvStatus struct {
	Engine             string   `json:"engine"`
	ClamdSocket        string   `json:"clamd_socket"`
	ClamdSocketPresent bool     `json:"clamd_socket_present"`
	DbDir              string   `json:"db_dir"`
	DbDirPresent       bool     `json:"db_dir_present"`
	DbVersion          string   `json:"db_version"`
	Mirror             string   `json:"mirror"`
	LastUpdateUnix     *int64   `json:"last_update_unix,omitempty"`
	LastScanUnix       *int64   `json:"last_scan_unix,omitempty"`
	TotalScans         uint64   `json:"total_scans"`
	TotalDetections    uint64   `json:"total_detections"`
	TotalQuarantined   uint64   `json:"total_quarantined"`
	QuarantineDir      string   `json:"quarantine_dir"`
	CvdDatabases       []string `json:"cvd_databases"`
	CustomHdbCount     int      `json:"custom_hdb_count"`
	CustomHsbCount     int      `json:"custom_hsb_count"`
	WhitelistFpCount   int      `json:"whitelist_fp_count"`
	DaemonReachable    bool     `json:"daemon_reachable"`
	Ready              bool     `json:"ready"`
}

// ClamAvScanRequest clamav.scan JSON-RPC 2.0 istek modeli
type ClamAvScanRequest struct {
	Path           string `json:"path"`
	TenantUser     string `json:"tenant_user,omitempty"`
	Recursive      bool   `json:"recursive"`
	AutoQuarantine bool   `json:"auto_quarantine"`
	DryRun         bool   `json:"dry_run,omitempty"`
}

// ClamAvScanResult clamav.scan JSON-RPC 2.0 yanıt modeli
type ClamAvScanResult struct {
	Engine           string `json:"engine"`
	TargetPath       string `json:"target_path"`
	FilesScanned     int    `json:"files_scanned"`
	InfectedFiles    int    `json:"infected_files"`
	SkippedFiles     int    `json:"skipped_files"`
	ScanDurationMs   uint64 `json:"scan_duration_ms"`
	AutoQuarantine   bool   `json:"auto_quarantine"`
	QuarantinedCount int    `json:"quarantined_count"`
}

// TenantApplyResult tenant.apply JSON-RPC 2.0 yanıt modeli
type TenantApplyResult struct {
	Applied        bool   `json:"applied"`
	TenantID       string `json:"tenant_id"`
	TenantUser     string `json:"tenant_user"`
	Profile        string `json:"profile"`
	EntryProcesses uint32 `json:"entry_processes"`
}

// TenantStatsResult tenant.stats JSON-RPC 2.0 yanıt modeli
type TenantStatsResult struct {
	TenantID             string  `json:"tenant_id"`
	Window               string  `json:"window"`
	CpuPercent           float64 `json:"cpu_percent"`
	MemoryMB             float64 `json:"memory_mb"`
	EntryProcessesActive uint32  `json:"entry_processes_active"`
	EntryProcessesLimit  uint32  `json:"entry_processes_limit"`
	Ep508Faults          uint64  `json:"ep_508_faults"`
}

// JsonRpcRequest JSON-RPC 2.0 istek zarfı
type JsonRpcRequest struct {
	JsonRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

// JsonRpcError JSON-RPC 2.0 hata nesnesi
type JsonRpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *JsonRpcError) Error() string {
	return e.Message
}

// JsonRpcResponse JSON-RPC 2.0 yanıt zarfı
type JsonRpcResponse struct {
	JsonRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *JsonRpcError   `json:"error,omitempty"`
}
