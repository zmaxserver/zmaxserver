<?php

/**
 * ZMax Web Server Enterprise - Güvenlik, WAF ve ClamAV Kontrolcüsü
 *
 * OWASP CRS v3.3, Token Bucket Hız Sınırı, Slowloris koruması ve
 * /run/zmax/isolator.sock üzerinden ClamAV / Malware / İzolasyon olaylarını yönetir.
 */
class SecurityController extends pm_Controller_Action
{
    /**
     * Güvenlik özeti + canlı ClamAV durumunu JSON olarak döndürür.
     */
    public function indexAction()
    {
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();

        $client = $this->createIsolationClient();
        $clamavResp = $client->getClamAvStatus();
        $eventsResp = $client->getEventsTail(20);

        $securityData = [
            'rate_limit' => [
                'enabled' => true,
                'rate' => '20 req/s',
                'burst' => 50,
                'algorithm' => 'Token Bucket',
            ],
            'slowloris' => [
                'enabled' => true,
                'header_timeout_sec' => 10,
                'body_timeout_sec' => 30,
            ],
            'waf' => [
                'enabled' => true,
                'ruleset' => 'OWASP Core Rule Set (CRS) v3.3',
                'paranoia_level' => 1,
                'sqli_protection' => true,
                'xss_protection' => true,
                'rce_protection' => true,
                'path_traversal' => true,
            ],
            'clamav' => $clamavResp['ok']
                ? $clamavResp['result']
                : [
                    'ready' => false,
                    'daemon_reachable' => false,
                    'message' => $clamavResp['error']['message'] ?? 'zmax-isolatord bağlantısı yok',
                ],
            'recent_events' => $eventsResp['ok'] ? ($eventsResp['result']['events'] ?? []) : [],
        ];

        $this->sendJson([
            'success' => true,
            'security' => $securityData,
        ]);
    }

    public function statusAction()
    {
        $this->indexAction();
    }

    /**
     * Kiracı veya alan adı dizininde ClamAV taraması tetikler (yalnız JSON-RPC IPC).
     */
    public function scanAction()
    {
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();

        $domain = trim((string)($this->getRequest()->getPost('domain') ?: $this->getRequest()->getParam('domain', '')));
        $tenantUser = trim((string)($this->getRequest()->getPost('tenant_user') ?: $this->getRequest()->getParam('tenant_user', '')));

        if ($domain === '' || !preg_match('/^[a-zA-Z0-9.-]+$/', $domain) || strpos($domain, '..') !== false) {
            $this->sendJson(['success' => false, 'message' => 'Geçersiz alan adı.']);
            return;
        }

        $targetPath = sprintf('/var/www/vhosts/%s/httpdocs', $domain);
        $client = $this->createIsolationClient();
        $resp = $client->scanClamAv($targetPath, $tenantUser !== '' ? $tenantUser : null, true);

        if (!$resp['ok']) {
            $this->sendJson([
                'success' => false,
                'message' => $resp['error']['message'] ?? 'ClamAV taraması başlatılamadı.',
            ]);
            return;
        }

        $this->sendJson([
            'success' => true,
            'scan' => $resp['result'],
        ]);
    }

    /**
     * ClamAV imza veritabanını günceller.
     */
    public function updateClamavAction()
    {
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();

        $client = $this->createIsolationClient();
        $resp = $client->updateClamAv(true);

        $this->sendJson([
            'success' => !empty($resp['ok']),
            'result' => $resp['result'] ?? null,
            'message' => !empty($resp['ok'])
                ? 'ClamAV imza veritabanı güncellendi.'
                : ($resp['error']['message'] ?? 'Güncelleme başarısız.'),
        ]);
    }

    private function createIsolationClient(): Modules_PleskZmax_IsolationClient
    {
        if (!class_exists('Modules_PleskZmax_IsolationClient')) {
            require_once dirname(__DIR__) . '/library/IsolationClient.php';
        }
        return new Modules_PleskZmax_IsolationClient();
    }

    private function sendJson(array $payload): void
    {
        $this->getResponse()
            ->setHeader('Content-Type', 'application/json; charset=UTF-8')
            ->setBody(json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    }
}
