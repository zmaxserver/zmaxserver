<?php

/**
 * ZMax Web Server Enterprise - Plesk Sanal Konak (VHost) ve İzolasyon Yöneticisi
 *
 * /etc/zmax/conf/vhosts/<domain>.toml yapılandırmalarını üretir,
 * TenantSpec JSON-RPC 2.0 nesnesine dönüştürür ve /run/zmax/isolator.sock
 * üzerinden zmax-isolatord ile senkronize eder.
 */
class Modules_PleskZmax_VHostManager
{
    public const CONF_DIR = '/etc/zmax';
    public const VHOSTS_DIR = '/etc/zmax/conf/vhosts';
    public const CACHE_DIR = '/var/cache/zmax/cachedata';

    /**
     * Plesk üzerindeki alan adlarını canlı DB/SDK üzerinden çeker.
     *
     * @return array
     */
    public static function getDomains(): array
    {
        $domainList = [];

        if (class_exists('pm_Bootstrap')) {
            try {
                $db = pm_Bootstrap::getDbAdapter();
                if ($db && method_exists($db, 'fetchAll')) {
                    $rows = $db->fetchAll("
                        SELECT d.id, d.name, d.status, h.www_root, h.php_handler_id, su.login AS sys_user
                        FROM domains d
                        LEFT JOIN hosting h ON d.id = h.dom_id
                        LEFT JOIN sys_users su ON h.sys_user_id = su.id
                        WHERE d.webspace_id = 0
                    ");
                    if (is_array($rows) && !empty($rows)) {
                        foreach ($rows as $r) {
                            $name = $r['name'] ?? '';
                            if ($name === '') {
                                continue;
                            }
                            $handler = $r['php_handler_id'] ?? 'plesk-php83-fpm';
                            $sysUser = $r['sys_user'] ?? preg_replace('/[^a-zA-Z0-9_]/', '_', $name);
                            $domainList[] = [
                                'id' => (int)($r['id'] ?? 0),
                                'name' => $name,
                                'tenant_user' => $sysUser,
                                'docroot' => !empty($r['www_root']) ? $r['www_root'] : sprintf('/var/www/vhosts/%s/httpdocs', $name),
                                'php_handler' => $handler,
                                'cache_enabled' => true,
                                'status' => (isset($r['status']) && (int)$r['status'] === 0) ? 'active' : 'disabled',
                            ];
                        }
                    }
                }
            } catch (Throwable $e) {
                // DB sorgusu başarısız olursa SDK adımına geç
            }
        }

        if (empty($domainList) && class_exists('pm_Domain')) {
            try {
                $domains = pm_Domain::getAllDomains();
                if (is_array($domains)) {
                    foreach ($domains as $d) {
                        if (!is_object($d)) {
                            continue;
                        }
                        $name = method_exists($d, 'getName') ? $d->getName() : (string)$d;
                        $id = method_exists($d, 'getId') ? (int)$d->getId() : 0;
                        $isActive = method_exists($d, 'isActive') ? (bool)$d->isActive() : true;
                        $sysUser = method_exists($d, 'getSysUserLogin')
                            ? (string)$d->getSysUserLogin()
                            : preg_replace('/[^a-zA-Z0-9_]/', '_', $name);

                        $domainList[] = [
                            'id' => $id,
                            'name' => $name,
                            'tenant_user' => $sysUser,
                            'docroot' => sprintf('/var/www/vhosts/%s/httpdocs', $name),
                            'php_handler' => 'plesk-php83-fpm',
                            'cache_enabled' => true,
                            'status' => $isActive ? 'active' : 'disabled',
                        ];
                    }
                }
            } catch (Throwable $e) {
                // SDK başarısız olursa geliştirme fallback'ine geç
            }
        }

        if (empty($domainList)) {
            $domainList = [
                [
                    'id' => 1,
                    'name' => 'lunixpanel.com',
                    'tenant_user' => 'web101',
                    'docroot' => '/var/www/vhosts/lunixpanel.com/httpdocs',
                    'php_handler' => 'zmax-fastcgi-8.3',
                    'cache_enabled' => true,
                    'status' => 'active',
                ],
                [
                    'id' => 2,
                    'name' => 'demo-eticaret.com',
                    'tenant_user' => 'web102',
                    'docroot' => '/var/www/vhosts/demo-eticaret.com/httpdocs',
                    'php_handler' => 'plesk-php82-fpm',
                    'cache_enabled' => true,
                    'status' => 'active',
                ],
            ];
        }

        return $domainList;
    }

    /**
     * Alan adı verisinden evrensel TenantSpec JSON-RPC 2.0 yükü oluşturur.
     */
    public static function buildTenantSpec(array $domainData, string $profile = 'standard'): array
    {
        $domainName = trim((string)($domainData['name'] ?? ''));
        $docroot = (string)($domainData['docroot'] ?? sprintf('/var/www/vhosts/%s/httpdocs', $domainName));
        $tenantIdNum = max(1, (int)($domainData['id'] ?? 1));
        $rawUser = (string)($domainData['tenant_user'] ?? ('web' . $tenantIdNum));
        $tenantUser = preg_replace('/[^a-zA-Z0-9_.-]/', '_', $rawUser);
        if (!Modules_PleskZmax_IsolationClient::validateTenantUser($tenantUser)) {
            $tenantUser = 'web_' . $tenantIdNum;
        }

        $uid = max(1000, (int)($domainData['uid'] ?? (1000 + $tenantIdNum)));
        $gid = max(1000, (int)($domainData['gid'] ?? $uid));
        if (function_exists('posix_getpwnam')) {
            $pw = @posix_getpwnam($tenantUser);
            if (is_array($pw) && !empty($pw['uid']) && (int)$pw['uid'] >= 1) {
                $uid = (int)$pw['uid'];
                $gid = max(1, (int)($pw['gid'] ?? $uid));
            }
        }

        $handler = (string)($domainData['php_handler'] ?? 'plesk-php83-fpm');
        $sapi = (stripos($handler, 'lsphp') !== false || stripos($handler, 'fastcgi') !== false) ? 'lsapi' : 'fpm';
        $phpVer = '8.3';
        if (preg_match('/(8\.[2-5]|8[2-5])/', $handler, $m)) {
            $v = str_replace('.', '', $m[1]);
            $phpVer = substr($v, 0, 1) . '.' . substr($v, 1, 1);
        }

        $allowedProfiles = ['starter', 'standard', 'business', 'vip', 'custom'];
        if (!in_array($profile, $allowedProfiles, true)) {
            $profile = 'standard';
        }

        return [
            'panel_type' => 'plesk',
            'tenant_id' => 'sub_' . $tenantIdNum,
            'tenant_user' => $tenantUser,
            'tenant_uid' => $uid,
            'tenant_gid' => $gid,
            'home_dir' => sprintf('/var/www/vhosts/%s', $domainName),
            'domains' => [
                [
                    'name' => $domainName,
                    'doc_root' => $docroot,
                    'aliases' => ['www.' . $domainName],
                    'php_sapi' => $sapi,
                    'php_version' => $phpVer,
                    'ssl_enabled' => true,
                ],
            ],
            'limits' => [
                'enabled' => true,
                'profile' => $profile,
                'cpu_quota_percent' => 100,
                'mem_high_mb' => 768,
                'mem_max_mb' => 1024,
                'mem_swap_max_mb' => 0,
                'io_read_bps' => 52428800,
                'io_write_bps' => 26214400,
                'iops_max' => 2000,
                'nproc_max' => 64,
                'entry_processes' => 20,
                'ep_queue_timeout_ms' => 1500,
                'ep_status_code' => 508,
                'cage_mode' => 'systemd_landlock',
                'snuffleupagus_mode' => 'simulation',
                'snuffleupagus_profile' => 'wordpress',
                'db_mode' => 'shared_governed',
                'db_max_connections' => 25,
                'db_max_query_time_sec' => 15,
                'egress_mode' => 'restricted',
                'block_smtp_ports' => true,
                'allow_outbound_ports' => [80, 443],
            ],
            'db_users' => [],
        ];
    }

    /**
     * Alan adına özel standart ZMax VHost TOML yapılandırmasını üretir.
     */
    public static function generateToml(string $domainName, array $data = []): string
    {
        $domainName = trim($domainName);
        $docroot = $data['docroot'] ?? sprintf('/var/www/vhosts/%s/httpdocs', $domainName);
        $handlerId = $data['php_handler'] ?? 'plesk-php83-fpm';
        $upstreamSocket = self::resolveUpstreamSocket($domainName, $handlerId);
        $tenantUser = $data['tenant_user'] ?? preg_replace('/[^a-zA-Z0-9_]/', '_', $domainName);
        $subId = 'sub_' . max(1, (int)($data['id'] ?? 1));

        $toml = [
            '# ============================================================',
            sprintf('# ZMax Sanal Konak Yapılandırması: %s (Plesk Entegrasyonu)', $domainName),
            '# ============================================================',
            '',
            '[vhost]',
            sprintf('name = "%s"', $domainName),
            sprintf('aliases = ["www.%s"]', $domainName),
            sprintf('document_root = "%s"', $docroot),
            'index_files = ["index.php", "index.html", "index.htm"]',
            '',
            '[vhost.cache]',
            'enabled = true',
            'expire = 600',
            'lscache = true',
            '',
            '[vhost.php]',
            'enabled = true',
            'sapi = "fastcgi"',
            sprintf('upstream = "%s"', $upstreamSocket),
            'dial_timeout_ms = 3000',
            'io_timeout_secs = 60',
            'keep_conn = true',
            'max_idle_conns = 32',
            '',
            '[vhost.ssl]',
            sprintf('certificate = "/var/www/vhosts/system/%s/etc/cert.pem"', $domainName),
            sprintf('key = "/var/www/vhosts/system/%s/etc/privkey.pem"', $domainName),
            '',
            '[vhost.tls]',
            'http2 = true',
            '',
            '[vhost.logging]',
            'enabled = true',
            sprintf('access_log = "/var/www/vhosts/system/%s/logs/proxy_access_log"', $domainName),
            sprintf('error_log = "/var/www/vhosts/system/%s/logs/proxy_error_log"', $domainName),
            '',
            '[vhost.static]',
            'precompressed = true',
            'brotli = true',
            'gzip = true',
            '',
            '[vhost.rewrite]',
            'enabled = true',
            'htaccess = true',
            '',
            '[vhost.isolation]',
            'enabled = true',
            'profile = "standard"',
            sprintf('tenant_user = "%s"', $tenantUser),
            sprintf('subscription_id = "%s"', $subId),
            'entry_processes = 20',
            'ep_status_code = 508',
            'cage_mode = "systemd_landlock"',
        ];

        return implode("\n", $toml) . "\n";
    }

    /**
     * Tek bir alan adının VHost TOML dosyasını yazar, izolasyonu uygular ve reload gönderir.
     */
    public static function syncDomain(string $domainName): bool
    {
        $domainName = trim($domainName);
        if ($domainName === '' || !preg_match('/^[a-zA-Z0-9.-]+$/', $domainName) || strpos($domainName, '..') !== false) {
            return false;
        }

        $allDomains = self::getDomains();
        $targetData = ['id' => 1, 'name' => $domainName];
        foreach ($allDomains as $d) {
            if (($d['name'] ?? '') === $domainName) {
                $targetData = $d;
                break;
            }
        }

        $tomlContent = self::generateToml($domainName, $targetData);
        $targetFile = sprintf('%s/%s.toml', self::VHOSTS_DIR, $domainName);

        if (!is_dir(self::VHOSTS_DIR)) {
            @mkdir(self::VHOSTS_DIR, 0755, true);
        }

        $written = @file_put_contents($targetFile, $tomlContent);
        if ($written !== false) {
            self::syncTenantIsolation($targetData);
            self::reloadZmax();
            return true;
        }

        return false;
    }

    /**
     * Alan adının TenantSpec izolasyonunu /run/zmax/isolator.sock üzerinden senkronize eder.
     */
    public static function syncTenantIsolation(array $domainData, string $profile = 'standard'): array
    {
        if (!class_exists('Modules_PleskZmax_IsolationClient')) {
            require_once __DIR__ . '/IsolationClient.php';
        }
        $client = new Modules_PleskZmax_IsolationClient();
        if (!$client->isAvailable()) {
            return ['ok' => false, 'skipped' => true];
        }
        $spec = self::buildTenantSpec($domainData, $profile);
        return $client->applyTenant($spec);
    }

    /**
     * Alan adına ait VHost TOML dosyasını ve kiracı izolasyonunu kaldırır.
     */
    public static function removeDomain(string $domainName): bool
    {
        $domainName = trim($domainName);
        if ($domainName === '' || !preg_match('/^[a-zA-Z0-9.-]+$/', $domainName) || strpos($domainName, '..') !== false) {
            return false;
        }
        $targetFile = sprintf('%s/%s.toml', self::VHOSTS_DIR, $domainName);

        if (!class_exists('Modules_PleskZmax_IsolationClient')) {
            require_once __DIR__ . '/IsolationClient.php';
        }
        $client = new Modules_PleskZmax_IsolationClient();
        if ($client->isAvailable()) {
            $client->removeTenant($domainName);
        }

        if (file_exists($targetFile)) {
            @unlink($targetFile);
            self::reloadZmax();
            return true;
        }

        return false;
    }

    /**
     * VHost yapılandırmalarını onarır.
     */
    public static function repairVhosts(string $target = 'all'): array
    {
        if (!is_dir(self::VHOSTS_DIR)) {
            @mkdir(self::VHOSTS_DIR, 0755, true);
        }
        if (!is_dir(self::CACHE_DIR)) {
            @mkdir(self::CACHE_DIR, 0755, true);
        }

        $allDomains = self::getDomains();
        $targetDomains = [];
        $target = trim($target);

        if ($target === '' || $target === 'all') {
            $targetDomains = $allDomains;
        } else {
            $requestedNames = array_filter(array_map('trim', explode(',', $target)), static function ($name) {
                return $name !== '' && preg_match('/^[a-zA-Z0-9.-]+$/', $name) && strpos($name, '..') === false;
            });

            foreach ($allDomains as $d) {
                if (in_array($d['name'], $requestedNames, true)) {
                    $targetDomains[] = $d;
                }
            }

            $foundNames = array_column($targetDomains, 'name');
            foreach ($requestedNames as $reqName) {
                if (!in_array($reqName, $foundNames, true)) {
                    $targetDomains[] = [
                        'id' => 0,
                        'name' => $reqName,
                        'tenant_user' => preg_replace('/[^a-zA-Z0-9_]/', '_', $reqName),
                        'docroot' => sprintf('/var/www/vhosts/%s/httpdocs', $reqName),
                        'php_handler' => 'plesk-php83-fpm',
                        'cache_enabled' => true,
                        'status' => 'active',
                    ];
                }
            }
        }

        $synced = 0;
        $failed = 0;
        foreach ($targetDomains as $d) {
            $name = $d['name'];
            $content = self::generateToml($name, $d);
            $file = sprintf('%s/%s.toml', self::VHOSTS_DIR, $name);
            if (@file_put_contents($file, $content) !== false) {
                self::syncTenantIsolation($d);
                $synced++;
            } else {
                $failed++;
            }
        }

        self::reloadZmax();

        return [
            'success' => $failed === 0,
            'total' => count($targetDomains),
            'synced' => $synced,
            'failed' => $failed,
            'target' => $target,
        ];
    }

    /**
     * ZMax servisine graceful reload gönderir.
     */
    public static function reloadZmax(): bool
    {
        $reloaded = false;

        if (class_exists('Modules_PleskZmax_ApiClient')) {
            try {
                $reloaded = Modules_PleskZmax_ApiClient::reload();
            } catch (Exception $e) {
                $reloaded = false;
            }
        }

        if (!$reloaded && class_exists('pm_ApiCli')) {
            try {
                pm_ApiCli::callSbin('zmaxctl', ['--reload']);
                $reloaded = true;
            } catch (Exception $e) {
                $reloaded = false;
            }
        }

        return $reloaded;
    }

    /**
     * PHP Handler kimliğine ve alan adına göre upstream soket yolunu çözer.
     */
    public static function resolveUpstreamSocket(string $domainName, string $handlerId): string
    {
        if (strpos($handlerId, 'lsphp') !== false || strpos($handlerId, 'fastcgi') !== false) {
            if (preg_match('/(\d+)/', $handlerId, $m)) {
                return sprintf('unix:/usr/local/lsws/lsphp%s/bin/lsphp.sock', $m[1]);
            }
            return 'unix:/run/zmax/lsphp.sock';
        }

        return sprintf('unix:/var/www/vhosts/system/%s/php-fpm.sock', $domainName);
    }
}
