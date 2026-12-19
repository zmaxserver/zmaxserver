<?php

/**
 * ZMAX Server - HestiaCP İnce Adaptörü (Admin + Müşteri Self-Servis Yüzü)
 *
 * Sıfır shell enjeksiyonu: Asla exec(), shell_exec(), system(), passthru() veya proc_open() kullanmaz.
 * /run/zmax/isolator.sock üzerinden JSON-RPC 2.0 ile zmax-isolatord'a bağlanır.
 */
final class ZmaxHestiaRpc
{
    public const SOCKET_PATH = '/run/zmax/isolator.sock';
    private const FORBIDDEN_USERS = ['root', 'daemon', 'bin', 'sys', 'sync', 'shutdown', 'halt', 'nobody'];

    public static function validateUser(string $user): bool
    {
        if ($user === '' || strlen($user) > 64 || strpos($user, '..') !== false) {
            return false;
        }
        if (in_array(strtolower($user), self::FORBIDDEN_USERS, true)) {
            return false;
        }
        return (bool)preg_match('/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/', $user);
    }

    public static function call(string $method, ?array $params = null): array
    {
        $method = trim($method);
        if (!preg_match('/^[a-z0-9_]+\.[a-z0-9_]+$/', $method)) {
            return ['ok' => false, 'error' => ['code' => -32600, 'message' => 'Geçersiz metot adı.']];
        }
        if (!file_exists(self::SOCKET_PATH)) {
            return ['ok' => false, 'unavailable' => true, 'error' => ['code' => -32001, 'message' => 'İzolasyon soketi erişilebilir değil.']];
        }

        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client('unix://' . self::SOCKET_PATH, $errno, $errstr, 4.0);
        if ($stream === false) {
            return ['ok' => false, 'unavailable' => true, 'error' => ['code' => -32002, 'message' => $errstr ?: 'Soket hatası']];
        }

        stream_set_timeout($stream, 4);
        $payload = json_encode([
            'jsonrpc' => '2.0',
            'id' => uniqid('hestia_', true),
            'method' => $method,
            'params' => $params === null ? new \stdClass() : $params,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        if ($payload === false || @fwrite($stream, $payload . "\n") === false) {
            fclose($stream);
            return ['ok' => false, 'error' => ['code' => -32003, 'message' => 'Yazma hatası.']];
        }
        @fflush($stream);

        $line = @fgets($stream, 1048576);
        fclose($stream);
        if ($line === false || trim($line) === '') {
            return ['ok' => false, 'error' => ['code' => -32004, 'message' => 'Boş yanıt.']];
        }

        $decoded = json_decode(trim($line), true);
        if (!is_array($decoded) || isset($decoded['error'])) {
            return ['ok' => false, 'error' => $decoded['error'] ?? ['code' => -32700, 'message' => 'Çözümleme hatası']];
        }
        return ['ok' => true, 'result' => $decoded['result'] ?? []];
    }

    public static function buildTenantSpec(string $user, string $domain, string $profile = 'standard'): array
    {
        $pw = function_exists('posix_getpwnam') ? @posix_getpwnam($user) : false;
        $uid = is_array($pw) ? max(1, (int)$pw['uid']) : 1001;
        $gid = is_array($pw) ? max(1, (int)$pw['gid']) : 1001;

        return [
            'panel_type' => 'hestiacp',
            'tenant_id' => 'hestia_' . $user,
            'tenant_user' => $user,
            'tenant_uid' => $uid,
            'tenant_gid' => $gid,
            'home_dir' => sprintf('/home/%s', $user),
            'domains' => [
                [
                    'name' => $domain,
                    'doc_root' => sprintf('/home/%s/web/%s/public_html', $user, $domain),
                    'aliases' => ['www.' . $domain],
                    'php_sapi' => 'fpm',
                    'php_version' => '8.3',
                    'ssl_enabled' => true,
                ],
            ],
            'limits' => [
                'enabled' => true,
                'profile' => in_array($profile, ['starter', 'standard', 'business', 'vip', 'custom'], true) ? $profile : 'standard',
                'cpu_quota_percent' => 100,
                'mem_high_mb' => 768,
                'mem_max_mb' => 1024,
                'entry_processes' => 20,
                'ep_status_code' => 508,
                'cage_mode' => 'systemd_landlock',
                'egress_mode' => 'restricted',
                'block_smtp_ports' => true,
            ],
            'db_users' => [],
        ];
    }
}

$sessionUser = trim((string)($_SESSION['user'] ?? ($_SERVER['REMOTE_USER'] ?? 'admin')));
$isAdmin = ($sessionUser === 'admin' || $sessionUser === 'root');
$effectiveUser = ZmaxHestiaRpc::validateUser($sessionUser) ? $sessionUser : 'hestiauser';
$scope = $isAdmin ? 'admin' : ('tenant:' . $effectiveUser);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=UTF-8');
    $action = trim((string)($_POST['action'] ?? ''));

    if ($action === 'apply_tenant') {
        $targetUser = $isAdmin ? trim((string)($_POST['tenant_user'] ?? '')) : $effectiveUser;
        $domain = trim((string)($_POST['domain'] ?? ''));
        $profile = trim((string)($_POST['profile'] ?? 'standard'));
        if (!ZmaxHestiaRpc::validateUser($targetUser) || !preg_match('/^[a-zA-Z0-9.-]+$/', $domain)) {
            echo json_encode(['ok' => false, 'message' => 'Geçersiz kullanıcı veya alan adı.']);
            exit;
        }
        $spec = ZmaxHestiaRpc::buildTenantSpec($targetUser, $domain, $profile);
        echo json_encode(ZmaxHestiaRpc::call('tenant.apply', $spec), JSON_UNESCAPED_UNICODE);
        exit;
    }

    if ($action === 'scan_clamav') {
        $targetUser = $isAdmin ? trim((string)($_POST['tenant_user'] ?? $effectiveUser)) : $effectiveUser;
        $domain = trim((string)($_POST['domain'] ?? ''));
        if (!ZmaxHestiaRpc::validateUser($targetUser) || !preg_match('/^[a-zA-Z0-9.-]+$/', $domain)) {
            echo json_encode(['ok' => false, 'message' => 'Geçersiz tarama hedefi.']);
            exit;
        }
        echo json_encode(ZmaxHestiaRpc::call('clamav.scan', [
            'path' => sprintf('/home/%s/web/%s/public_html', $targetUser, $domain),
            'tenant_user' => $targetUser,
            'recursive' => true,
            'auto_quarantine' => true,
        ]), JSON_UNESCAPED_UNICODE);
        exit;
    }

    echo json_encode(['ok' => false, 'message' => 'Bilinmeyen işlem.']);
    exit;
}

$clamav = ZmaxHestiaRpc::call('clamav.status', null);
$stats = ZmaxHestiaRpc::call('tenant.stats', $isAdmin ? ['window' => '15dk'] : ['tenant_id' => 'hestia_' . $effectiveUser, 'window' => '15dk']);
$webAdminUrl = (string)($_ENV['ZMAX_WEBADMIN_URL'] ?? 'https://127.0.0.1:7089');
$ssoToken = (string)($_ENV['ZMAX_SSO_TOKEN'] ?? '');
?>
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ZMAX Server — HestiaCP İzolasyon ve Güvenlik</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
    <link rel="stylesheet" href="css/hestia-zmax.css">
    <script src="../common/sso_embed.js" defer></script>
    <script src="js/hestia-zmax.js" defer></script>
</head>
<body class="zmax-hc-body">
    <header class="border-bottom bg-white py-3">
        <div class="container-fluid d-flex flex-wrap justify-content-between align-items-center gap-2">
            <div>
                <h1 class="h5 mb-0 fw-bold">ZMAX Server — HestiaCP İzolasyon Modülü</h1>
                <small class="text-secondary">
                    Mod: <strong><?php echo $isAdmin ? 'Sunucu Yöneticisi' : 'Müşteri Self-Servis'; ?></strong>
                    &bull; Kapsam: <code><?php echo htmlspecialchars($scope, ENT_QUOTES, 'UTF-8'); ?></code>
                </small>
            </div>
            <span class="badge text-bg-primary">Kapsam: <?php echo htmlspecialchars($scope, ENT_QUOTES, 'UTF-8'); ?></span>
        </div>
    </header>

    <main class="container-fluid py-4">
        <div id="zmaxHcStatus" class="alert alert-info d-none" role="status" aria-live="polite"></div>

        <nav class="nav nav-pills mb-4 gap-2" aria-label="HestiaCP Sekmeleri">
            <button type="button" class="nav-link active" data-hc-tab="hc-overview">Kiracı &amp; ClamAV</button>
            <button type="button" class="nav-link" data-hc-tab="hc-embed">ZMAX WebAdmin (?embed=1)</button>
        </nav>

        <section id="hc-overview" data-hc-panel="1">
            <div class="row g-3">
                <div class="col-lg-6">
                    <div class="card shadow-sm h-100">
                        <div class="card-header bg-white"><h2 class="h6 mb-0">Hızlı Kiracı İzolasyonu ve Malware Tarama</h2></div>
                        <div class="card-body">
                            <form id="zmaxHcForm" class="vstack gap-3">
                                <?php if ($isAdmin): ?>
                                <div>
                                    <label for="hcUserInput" class="form-label">Hestia Kullanıcısı</label>
                                    <input type="text" id="hcUserInput" class="form-control" value="web101" required>
                                </div>
                                <?php endif; ?>
                                <div>
                                    <label for="hcDomainInput" class="form-label">Alan Adı</label>
                                    <input type="text" id="hcDomainInput" class="form-control" value="example.com" required>
                                </div>
                                <div>
                                    <label for="hcProfileSelect" class="form-label">İzolasyon Profili</label>
                                    <select id="hcProfileSelect" class="form-select">
                                        <option value="starter">Starter (%50 CPU / 512MB RAM / 10 EP)</option>
                                        <option value="standard" selected>Standard (%100 CPU / 1024MB RAM / 20 EP)</option>
                                        <option value="business">Business (%200 CPU / 2048MB RAM / 40 EP)</option>
                                        <option value="vip">VIP (%400 CPU / 4096MB RAM / 80 EP)</option>
                                    </select>
                                </div>
                                <div class="d-flex gap-2">
                                    <button type="button" class="btn btn-primary" data-hc-action="apply">İzolasyonu Uygula</button>
                                    <button type="button" class="btn btn-outline-danger" data-hc-action="scan">ClamAV Tarama Başlat</button>
                                </div>
                            </form>
                        </div>
                    </div>
                </div>
                <div class="col-lg-6">
                    <div class="card shadow-sm h-100">
                        <div class="card-header bg-white"><h2 class="h6 mb-0">ClamAV &amp; Telemetri Durumu</h2></div>
                        <div class="card-body">
                            <dl class="row mb-0">
                                <dt class="col-sm-5">ClamAV Motoru</dt>
                                <dd class="col-sm-7"><?php echo !empty($clamav['ok']) ? 'Hazır (zmax-clamav-bridge)' : 'Soket Bekleniyor'; ?></dd>
                                <dt class="col-sm-5">İmza Sürümü</dt>
                                <dd class="col-sm-7"><?php echo htmlspecialchars((string)($clamav['result']['db_version'] ?? 'N/A'), ENT_QUOTES, 'UTF-8'); ?></dd>
                                <dt class="col-sm-5">Aktif Soket</dt>
                                <dd class="col-sm-7"><code>/run/zmax/isolator.sock</code></dd>
                                <dt class="col-sm-5">İstatistik Durumu</dt>
                                <dd class="col-sm-7"><?php echo !empty($stats['ok']) ? 'Bağlı' : 'Çevrimdışı / Mock'; ?></dd>
                            </dl>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <section id="hc-embed" class="d-none" data-hc-panel="1">
            <div id="zmax-hestia-embed-host" class="zmax-hc-embed-host"
                data-base-url="<?php echo htmlspecialchars($webAdminUrl, ENT_QUOTES, 'UTF-8'); ?>"
                data-scope="<?php echo htmlspecialchars($scope, ENT_QUOTES, 'UTF-8'); ?>"
                data-view="isolation"
                data-sso-token="<?php echo htmlspecialchars($ssoToken, ENT_QUOTES, 'UTF-8'); ?>">
            </div>
        </section>
    </main>
</body>
</html>
