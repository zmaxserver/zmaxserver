<?php

/**
 * ZMAX Server - WHM Yönetici Eklentisi (Root / Reseller Yüzü)
 *
 * Sıfır inline CSS/JS, Semantic HTML + Bootstrap, sıkı JSON-RPC 2.0 IPC.
 */
require_once __DIR__ . '/zmax_rpc.php';

$remoteUser = $_SERVER['REMOTE_USER'] ?? 'root';
$isRootAdmin = ($remoteUser === 'root');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=UTF-8');
    if (!$isRootAdmin) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'message' => 'WHM yönetici yetkisi gereklidir.']);
        exit;
    }

    $action = trim((string)($_POST['action'] ?? ''));
    if ($action === 'apply_tenant') {
        $user = trim((string)($_POST['tenant_user'] ?? ''));
        $domain = trim((string)($_POST['domain'] ?? ''));
        $profile = trim((string)($_POST['profile'] ?? 'standard'));
        if (!ZmaxCpanelRpc::validateTenantUser($user) || !preg_match('/^[a-zA-Z0-9.-]+$/', $domain)) {
            echo json_encode(['ok' => false, 'message' => 'Geçersiz kiracı veya alan adı.']);
            exit;
        }
        $spec = ZmaxCpanelRpc::buildTenantSpec(['user' => $user, 'domain' => $domain, 'profile' => $profile]);
        echo json_encode(ZmaxCpanelRpc::call('tenant.apply', $spec), JSON_UNESCAPED_UNICODE);
        exit;
    }
    if ($action === 'clamav_scan') {
        $path = trim((string)($_POST['path'] ?? ''));
        if (!ZmaxCpanelRpc::validateSafePath($path)) {
            echo json_encode(['ok' => false, 'message' => 'Geçersiz tarama yolu.']);
            exit;
        }
        echo json_encode(ZmaxCpanelRpc::call('clamav.scan', ['path' => $path, 'recursive' => true, 'auto_quarantine' => true]), JSON_UNESCAPED_UNICODE);
        exit;
    }
    if ($action === 'clamav_update') {
        echo json_encode(ZmaxCpanelRpc::call('clamav.update', ['force' => true]), JSON_UNESCAPED_UNICODE);
        exit;
    }
    if ($action === 'repair_run') {
        echo json_encode(ZmaxCpanelRpc::call('repair.run', ['dry_run' => false]), JSON_UNESCAPED_UNICODE);
        exit;
    }

    echo json_encode(['ok' => false, 'message' => 'Desteklenmeyen işlem.']);
    exit;
}

$accounts = ZmaxCpanelRpc::listCpanelUsers();
$lveTop = ZmaxCpanelRpc::call('lvetop.sample', ['limit' => 25]);
$clamav = ZmaxCpanelRpc::call('clamav.status', null);
$webAdminUrl = (string)($_ENV['ZMAX_WEBADMIN_URL'] ?? 'https://127.0.0.1:7089');
$ssoToken = (string)($_ENV['ZMAX_SSO_TOKEN'] ?? '');
?>
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ZMAX Server — WHM Yönetici Konsolu</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
    <link rel="stylesheet" href="css/cpanel-zmax.css">
    <script src="../common/sso_embed.js" defer></script>
    <script src="js/cpanel-zmax.js" defer></script>
</head>
<body class="zmax-cp-body">
    <header class="zmax-cp-header border-bottom bg-white py-3">
        <div class="container-fluid d-flex flex-wrap justify-content-between align-items-center gap-2">
            <div>
                <h1 class="h5 mb-0 fw-bold">ZMAX Server — WHM Yönetici Merkezi</h1>
                <small class="text-secondary">Tüm cPanel kiracıları için LVE/EP508, ClamAV ve CageFS yönetimi</small>
            </div>
            <div class="d-flex gap-2">
                <button type="button" class="btn btn-outline-primary btn-sm" data-cp-action="clamav-update">ClamAV Güncelle</button>
                <button type="button" class="btn btn-warning btn-sm" data-cp-action="repair-run">Sistemi Onar</button>
            </div>
        </div>
    </header>

    <main class="container-fluid py-4">
        <div id="zmaxCpStatus" class="alert alert-info d-none" role="status" aria-live="polite"></div>

        <nav class="nav nav-tabs mb-4" aria-label="WHM Sekmeleri">
            <button type="button" class="nav-link active" data-cp-tab="panel-tenants">Kiracılar ve LVE</button>
            <button type="button" class="nav-link" data-cp-tab="panel-clamav">ClamAV ve Güvenlik</button>
            <button type="button" class="nav-link" data-cp-tab="panel-embed">ZMAX WebAdmin (SSO)</button>
        </nav>

        <section id="panel-tenants" data-cp-panel="1">
            <div class="card shadow-sm">
                <div class="card-header bg-white d-flex justify-content-between align-items-center">
                    <h2 class="h6 mb-0">cPanel Hesapları (<?php echo count($accounts); ?>)</h2>
                    <span class="badge text-bg-light">Soket: /run/zmax/isolator.sock</span>
                </div>
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0">
                        <thead class="table-light">
                            <tr>
                                <th>Kullanıcı</th>
                                <th>Birincil Alan Adı</th>
                                <th>UID / GID</th>
                                <th>Profil</th>
                                <th class="text-end">İşlem</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($accounts as $acc): ?>
                            <tr>
                                <td><code><?php echo htmlspecialchars($acc['user'], ENT_QUOTES, 'UTF-8'); ?></code></td>
                                <td><?php echo htmlspecialchars($acc['domain'], ENT_QUOTES, 'UTF-8'); ?></td>
                                <td><?php echo (int)$acc['uid']; ?> / <?php echo (int)$acc['gid']; ?></td>
                                <td><span class="badge text-bg-primary"><?php echo htmlspecialchars($acc['profile'], ENT_QUOTES, 'UTF-8'); ?></span></td>
                                <td class="text-end">
                                    <button type="button" class="btn btn-sm btn-outline-success"
                                        data-cp-action="apply-tenant"
                                        data-user="<?php echo htmlspecialchars($acc['user'], ENT_QUOTES, 'UTF-8'); ?>"
                                        data-domain="<?php echo htmlspecialchars($acc['domain'], ENT_QUOTES, 'UTF-8'); ?>"
                                        data-profile="<?php echo htmlspecialchars($acc['profile'], ENT_QUOTES, 'UTF-8'); ?>">
                                        İzolasyonu Uygula
                                    </button>
                                    <button type="button" class="btn btn-sm btn-outline-secondary"
                                        data-cp-action="clamav-scan"
                                        data-path="<?php echo htmlspecialchars('/home/' . $acc['user'] . '/public_html', ENT_QUOTES, 'UTF-8'); ?>">
                                        Malware Tara
                                    </button>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </section>

        <section id="panel-clamav" class="d-none" data-cp-panel="1">
            <div class="row g-3">
                <div class="col-md-6">
                    <div class="card shadow-sm h-100">
                        <div class="card-header bg-white"><h2 class="h6 mb-0">ClamAV Motor Durumu</h2></div>
                        <div class="card-body">
                            <dl class="row mb-0">
                                <dt class="col-sm-5">Motor</dt>
                                <dd class="col-sm-7"><?php echo htmlspecialchars((string)($clamav['result']['engine'] ?? 'zmax-clamav-bridge'), ENT_QUOTES, 'UTF-8'); ?></dd>
                                <dt class="col-sm-5">Veritabanı Sürümü</dt>
                                <dd class="col-sm-7"><?php echo htmlspecialchars((string)($clamav['result']['db_version'] ?? 'Bilinmiyor'), ENT_QUOTES, 'UTF-8'); ?></dd>
                                <dt class="col-sm-5">Toplam Tarama</dt>
                                <dd class="col-sm-7"><?php echo (int)($clamav['result']['total_scans'] ?? 0); ?></dd>
                                <dt class="col-sm-5">Karantina Sayısı</dt>
                                <dd class="col-sm-7"><?php echo (int)($clamav['result']['total_quarantined'] ?? 0); ?></dd>
                            </dl>
                        </div>
                    </div>
                </div>
                <div class="col-md-6">
                    <div class="card shadow-sm h-100">
                        <div class="card-header bg-white"><h2 class="h6 mb-0">Canlı LVE Top Özeti</h2></div>
                        <div class="card-body">
                            <p class="text-secondary small mb-0">
                                <?php echo !empty($lveTop['ok']) ? 'Canlı kiracı telemetrisi isolator.sock üzerinden alınıyor.' : 'zmax-isolatord soketi beklemede.'; ?>
                            </p>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <section id="panel-embed" class="d-none" data-cp-panel="1">
            <div id="zmax-cpanel-embed-host" class="zmax-cp-embed-host"
                data-base-url="<?php echo htmlspecialchars($webAdminUrl, ENT_QUOTES, 'UTF-8'); ?>"
                data-scope="admin"
                data-view="isolation"
                data-sso-token="<?php echo htmlspecialchars($ssoToken, ENT_QUOTES, 'UTF-8'); ?>">
            </div>
        </section>
    </main>
</body>
</html>
