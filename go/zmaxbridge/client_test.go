package zmaxbridge

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestClient_Version_Success(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/version" {
			t.Errorf("Beklenmeyen yol: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(VersionResponse{
			ServerVersion:     "1.0.0",
			ContractVersion:   "1.0",
			SupportedFeatures: []string{"h2", "tls", "purge", "waf"},
		})
	}))
	defer ts.Close()

	cfg := Config{
		TCPAddr:               ts.Listener.Addr().String(),
		Timeout:               2 * time.Second,
		ClientContractVersion: "1.0",
	}
	client := NewClient(cfg)

	ver, err := client.Version(context.Background())
	if err != nil {
		t.Fatalf("Version() basarisiz: %v", err)
	}
	if ver.ServerVersion != "1.0.0" {
		t.Errorf("Beklenen sunucu surumu 1.0.0, gelen: %s", ver.ServerVersion)
	}
}

func TestClient_Version_Mismatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(VersionResponse{
			ServerVersion:   "2.0.0",
			ContractVersion: "2.0",
		})
	}))
	defer ts.Close()

	cfg := Config{
		TCPAddr:               ts.Listener.Addr().String(),
		ClientContractVersion: "1.0",
	}
	client := NewClient(cfg)

	_, err := client.Version(context.Background())
	if err == nil {
		t.Fatal("Surum uyusmazliginda hata bekleniyordu, nil geldi")
	}
	if _, ok := err.(*ErrContractMismatch); !ok {
		t.Errorf("Beklenen hata türü ErrContractMismatch, gelen: %T", err)
	}
}

func TestClient_Validate_Rejected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ValidateResponse{
			Valid:      false,
			ErrorLine:  12,
			ErrorField: "root",
			Message:    "dizin mevcut degil",
		})
	}))
	defer ts.Close()

	client := NewClient(Config{TCPAddr: ts.Listener.Addr().String()})
	_, err := client.Validate(context.Background(), "test.com", "root = '/nonexistent'")
	if err == nil {
		t.Fatal("Gecersiz toml icin hata bekleniyordu")
	}
	rej, ok := err.(*ErrRejected)
	if !ok {
		t.Fatalf("Beklenen hata ErrRejected, gelen: %T", err)
	}
	if rej.Field != "root" {
		t.Errorf("Beklenen alan root, gelen: %s", rej.Field)
	}
}

func TestTenantSpec_ValidationAndDefaults(t *testing.T) {
	limits := DefaultIsolationLimits()
	if limits.EntryProcesses != 20 || limits.EpStatusCode != 508 {
		t.Fatalf("Beklenen EP 20 / 508, gelen: %d / %d", limits.EntryProcesses, limits.EpStatusCode)
	}

	validSpec := TenantSpec{
		PanelType: "zpanel",
		TenantID:  "sub_42",
		TenantUsr: "web101",
		TenantUID: 1001,
		TenantGID: 1001,
		HomeDir:   "/var/www/vhosts/example.com",
		Domains: []TenantDomain{
			{
				Name:       "example.com",
				DocRoot:    "/var/www/vhosts/example.com/httpdocs",
				PhpSapi:    "lsapi",
				PhpVersion: "8.4",
				SslEnabled: true,
			},
		},
		Limits: limits,
	}

	if err := ValidateTenantSpec(validSpec); err != nil {
		t.Fatalf("Gecerli TenantSpec dogrulanamadi: %v", err)
	}

	badUserSpec := validSpec
	badUserSpec.TenantUsr = "root"
	if err := ValidateTenantSpec(badUserSpec); err == nil {
		t.Fatal("root kullanicisi icin hata bekleniyordu")
	}

	badPathSpec := validSpec
	badPathSpec.HomeDir = "/var/www/../etc"
	if err := ValidateTenantSpec(badPathSpec); err == nil {
		t.Fatal("Path traversal icin hata bekleniyordu")
	}
}

func TestClamAvStatus_Unmarshal(t *testing.T) {
	raw := `{
		"engine": "zmax-clamav-bridge",
		"clamd_socket": "/run/clamav/clamd.ctl",
		"clamd_socket_present": true,
		"db_dir": "/var/lib/clamav",
		"db_dir_present": true,
		"db_version": "27450",
		"mirror": "database.clamav.net",
		"total_scans": 14,
		"total_detections": 2,
		"total_quarantined": 2,
		"quarantine_dir": "/var/lib/zmax/quarantine",
		"cvd_databases": ["main.cvd", "daily.cvd"],
		"custom_hdb_count": 3,
		"custom_hsb_count": 1,
		"whitelist_fp_count": 5,
		"daemon_reachable": true,
		"ready": true
	}`

	var status ClamAvStatus
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		t.Fatalf("ClamAvStatus cozumlenemedi: %v", err)
	}
	if !status.Ready || !status.DaemonReachable || status.DbVersion != "27450" || len(status.CvdDatabases) != 2 {
		t.Fatalf("ClamAvStatus alanlari beklenen degerde degil: %+v", status)
	}
}

func TestClient_IsolatorRPC_UnixSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "isolator.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("Unix domain soket bu ortamda acilamadi: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2; i++ {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			func(c net.Conn) {
				defer c.Close()
				line, readErr := bufio.NewReader(c).ReadBytes('\n')
				if readErr != nil {
					return
				}
				var req JsonRpcRequest
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				var result any
				switch req.Method {
				case "tenant.apply":
					result = TenantApplyResult{
						Applied:        true,
						TenantID:       "sub_42",
						TenantUser:     "web101",
						Profile:        "standard",
						EntryProcesses: 20,
					}
				case "clamav.status":
					result = ClamAvStatus{
						Engine:          "zmax-clamav-bridge",
						DbVersion:       "27450",
						DaemonReachable: true,
						Ready:           true,
					}
				}
				rawResult, _ := json.Marshal(result)
				resp := JsonRpcResponse{
					JsonRPC: "2.0",
					ID:      req.ID,
					Result:  rawResult,
				}
				out, _ := json.Marshal(resp)
				_, _ = c.Write(append(out, '\n'))
			}(conn)
		}
	}()

	client := NewClient(Config{Timeout: 2 * time.Second})
	client.SetIsolatorSocket(sockPath)

	applyRes, err := client.ApplyTenant(context.Background(), TenantSpec{
		PanelType: "zpanel",
		TenantID:  "sub_42",
		TenantUsr: "web101",
		TenantUID: 1001,
		TenantGID: 1001,
		HomeDir:   "/var/www/vhosts/example.com",
		Domains: []TenantDomain{
			{Name: "example.com", DocRoot: "/var/www/vhosts/example.com/httpdocs"},
		},
		Limits: DefaultIsolationLimits(),
	})
	if err != nil {
		t.Fatalf("ApplyTenant basarisiz: %v", err)
	}
	if !applyRes.Applied || applyRes.EntryProcesses != 20 {
		t.Fatalf("Beklenmeyen ApplyTenant yaniti: %+v", applyRes)
	}

	clamStatus, err := client.GetClamAvStatus(context.Background())
	if err != nil {
		t.Fatalf("GetClamAvStatus basarisiz: %v", err)
	}
	if !clamStatus.Ready || clamStatus.DbVersion != "27450" {
		t.Fatalf("Beklenmeyen ClamAvStatus yaniti: %+v", clamStatus)
	}

	<-done
}
