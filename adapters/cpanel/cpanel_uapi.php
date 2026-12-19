<?php

/**
 * ZMAX Server - cPanel Müşteri Self-Servis (UAPI) Yüzü
 *
 * Yalnızca oturum açmış cPanel kullanıcısının kendi tenant:<user> kapsamına erişir.
 * Sıfır inline CSS/JS, Semantic HTML + Bootstrap, sıfır shell enjeksiyonu.
 */
require_once __DIR__ . '/zmax_rpc.php';

$currentUser = trim((string)($_SERVER['REMOTE_USER'] ?? ($_SERVER['CPANEL_USER'] ?? '')));
if (!ZmaxCpanelRpc::validateTenantUser($currentUser)) {
    $currentUser = 'cpuser';
}

$scope = 'tenant:' . $currentUser;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=UTF-8');
    $action = trim((string)($_POST['action'] ?? ''));

    if ($action === 'my_stats') {
        echo json_encode(ZmaxCpanelRpc::call('tenant.stats', ['tenant_id' => 'cp_' . $currentUser, 'window' => '15dk']), JSON_UNESCAPED_UNICODE);
        exit;
    }
    if ($action === 'my_scan') {
        $path = sprintf('/home/%s/public_html', $currentUser);
        echo json_encode(ZmaxCpanelRpc::call('clamav.scan', [
            'path' => $path,
            'tenant_user' => $currentUser,
            'recursive' => true,
            'auto_quarantine' => true,
        ]), JSON_UNESCAPED_UNICODE);
        exit;
    }

    echo json_encode(['ok' => false, 'message' => 'Desteklenmeyen self-servis işlemi.']);
    exit;
}

$statsResp = ZmaxCpanelRpc::call('tenant.stats', ['tenant_id' => 'cp_' . $currentUser, 'window' => '15dk']);
$webAdminUrl = (string)($_ENV['ZMAX_WEBADMIN_URL'] ?? 'https://127.0.0.1:7089');
$ssoToken = (string)($_ENV['ZMAX_SSO_TOKEN'] ?? '');
?>
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ZMAX Server — Müşteri Performans ve İzolasyon Merkezi</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
    <link rel="stylesheet" href="css/cpanel-zmax.css">
    <script src="../common/sso_embed.js" defer></script>
    <script src="js/cpanel-zmax.js" defer></script>
</head>
<body class="zmax-cp-body">
    <header class="zmax-cp-header border-bottom bg-white py-3">
        <div class="container-fluid d-flex flex-wrap justify-content-between align-items-center gap-2">
            <div>
                <h1 class="h5 mb-0 fw-bold">ZMAX Hesap Performans &amp; Güvenlik Paneli</h1>
                <small class="text-secondary">Kiracı Kapsamı: <code><?php echo htmlspecialchars($scope, ENT_QUOTES, 'UTF-8'); ?></code></small>
            </div>
            <div class="d-flex gap-2">
                <button type="button" class="btn btn-primary btn-sm" data-cp-action="my-scan">Web Dizini Malware Taraması</button>
                <button type="button" class="btn btn-outline-secondary btn-sm" data-cp-action="refresh-my-stats">Kaynakları Yenile</button>
            </div>
        </div>
    </header>

    <main class="container-fluid py-4">
        <div id="zmaxCpStatus" class="alert alert-info d-none" role="status" aria-live="polite"></div>

        <section class="row g-3 mb-4" aria-label="Kaynak Kullanımı">
            <div class="col-md-3">
                <div class="card shadow-sm">
                    <div class="card-body">
                        <div class="text-secondary small">CPU Kullanımı</div>
                        <div class="h4 mb-0"><?php echo htmlspecialchars((string)($statsResp['result']['cpu_percent'] ?? '0'), ENT_QUOTES, 'UTF-8'); ?>%</div>
                    </div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card shadow-sm">
                    <div class="card-body">
                        <div class="text-secondary small">RAM Tüketimi</div>
                        <div class="h4 mb-0"><?php echo htmlspecialchars((string)($statsResp['result']['memory_mb'] ?? '0'), ENT_QUOTES, 'UTF-8'); ?> MB</div>
                    </div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card shadow-sm">
                    <div class="card-body">
                        <div class="text-secondary small">Giriş İşlemi (EP)</div>
                        <div class="h4 mb-0"><?php echo (int)($statsResp['result']['entry_processes_active'] ?? 0); ?> / <?php echo (int)($statsResp['result']['entry_processes_limit'] ?? 20); ?></div>
                    </div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card shadow-sm">
                    <div class="card-body">
                        <div class="text-secondary small">HTTP 508 Hataları</div>
                        <div class="h4 mb-0"><?php echo (int)($statsResp['result']['ep_508_faults'] ?? 0); ?></div>
                    </div>
                </div>
            </div>
        </section>

        <section aria-label="Gömülü Self-Servis Ekranı">
            <div id="zmax-cpanel-embed-host" class="zmax-cp-embed-host"
                data-base-url="<?php echo htmlspecialchars($webAdminUrl, ENT_QUOTES, 'UTF-8'); ?>"
                data-scope="<?php echo htmlspecialchars($scope, ENT_QUOTES, 'UTF-8'); ?>"
                data-view="isolation"
                data-sso-token="<?php echo htmlspecialchars($ssoToken, ENT_QUOTES, 'UTF-8'); ?>">
            </div>
        </section>
    </main>
</body>
</html>
