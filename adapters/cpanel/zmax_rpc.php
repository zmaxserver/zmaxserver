<?php

/**
 * ZMAX Server - cPanel / WHM Evrensel JSON-RPC 2.0 Soket Köprüsü
 *
 * Sıfır shell enjeksiyonu: Asla exec(), shell_exec(), system(), passthru() veya proc_open() kullanmaz.
 * Tüm izolasyon, ClamAV ve LVE işlemleri /run/zmax/isolator.sock (0660 root:zmaxadm) üzerinden yürütülür.
 */
final class ZmaxCpanelRpc
{
    public const SOCKET_PATH = '/run/zmax/isolator.sock';
    public const TIMEOUT_SEC = 5;

    private const FORBIDDEN_USERS = [
        'root', 'daemon', 'bin', 'sys', 'sync', 'shutdown', 'halt', 'nobody',
    ];

    /**
     * POSIX kullanıcı adını ve yasaklı sistem hesaplarını doğrular.
     */
    public static function validateTenantUser(string $user): bool
    {
        if ($user === '' || strlen($user) > 64 || strpos($user, '..') !== false) {
            return false;
        }
        if (in_array(strtolower($user), self::FORBIDDEN_USERS, true)) {
            return false;
        }
        return (bool)preg_match('/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/', $user);
    }

    /**
     * Mutlak dizin yolunda path traversal olmadığını doğrular.
     */
    public static function validateSafePath(string $path): bool
    {
        if ($path === '' || $path[0] !== '/' || strpos($path, "\0") !== false) {
            return false;
        }
        return !preg_match('#(^|/)\.\.(/|$)#', $path);
    }

    /**
     * /run/zmax/isolator.sock üzerinden satır sonu ayrılmış JSON-RPC 2.0 çağrısı yapar.
     */
    public static function call(string $method, ?array $params = null, string $socketPath = self::SOCKET_PATH): array
    {
        $method = trim($method);
        if (!preg_match('/^[a-z0-9_]+\.[a-z0-9_]+$/', $method)) {
            return ['ok' => false, 'error' => ['code' => -32600, 'message' => 'Geçersiz JSON-RPC metot adı.']];
        }

        if (!file_exists($socketPath)) {
            return [
                'ok' => false,
                'unavailable' => true,
                'error' => ['code' => -32001, 'message' => 'İzolasyon soketi bulunamadı: ' . $socketPath],
            ];
        }

        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client('unix://' . $socketPath, $errno, $errstr, (float)self::TIMEOUT_SEC);
        if ($stream === false) {
            return [
                'ok' => false,
                'unavailable' => true,
                'error' => ['code' => -32002, 'message' => sprintf('Soket bağlantı hatası (%d): %s', $errno, $errstr)],
            ];
        }

        stream_set_timeout($stream, self::TIMEOUT_SEC);
        $payload = json_encode([
            'jsonrpc' => '2.0',
            'id' => uniqid('cpanel_', true),
            'method' => $method,
            'params' => $params === null ? new \stdClass() : $params,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        if ($payload === false || @fwrite($stream, $payload . "\n") === false) {
            fclose($stream);
            return ['ok' => false, 'error' => ['code' => -32003, 'message' => 'İstek sokete yazılamadı.']];
        }
        @fflush($stream);

        $line = @fgets($stream, 1048576);
        fclose($stream);

        if ($line === false || trim($line) === '') {
            return ['ok' => false, 'error' => ['code' => -32004, 'message' => 'Soketten boş yanıt alındı.']];
        }

        $decoded = json_decode(trim($line), true);
        if (!is_array($decoded)) {
            return ['ok' => false, 'error' => ['code' => -32700, 'message' => 'JSON-RPC yanıtı çözümlenemedi.']];
        }
        if (isset($decoded['error'])) {
            return ['ok' => false, 'error' => $decoded['error']];
        }

        return ['ok' => true, 'result' => $decoded['result'] ?? []];
    }

    /**
     * cPanel hesap verisinden tenant_spec.schema.json uyumlu TenantSpec oluşturur.
     */
    public static function buildTenantSpec(array $account): array
    {
        $user = trim((string)($account['user'] ?? ''));
        $domain = trim((string)($account['domain'] ?? ''));
        $docRoot = trim((string)($account['doc_root'] ?? sprintf('/home/%s/public_html', $user)));
        $uid = max(1000, (int)($account['uid'] ?? 1000));
        $gid = max(1000, (int)($account['gid'] ?? $uid));
        $profile = (string)($account['profile'] ?? 'standard');

        if (!in_array($profile, ['starter', 'standard', 'business', 'vip', 'custom'], true)) {
            $profile = 'standard';
        }

        return [
            'panel_type' => 'cpanel',
            'tenant_id' => 'cp_' . $user,
            'tenant_user' => $user,
            'tenant_uid' => $uid,
            'tenant_gid' => $gid,
            'home_dir' => sprintf('/home/%s', $user),
            'domains' => [
                [
                    'name' => $domain,
                    'doc_root' => $docRoot,
                    'aliases' => ['www.' . $domain],
                    'php_sapi' => (string)($account['php_sapi'] ?? 'lsapi'),
                    'php_version' => (string)($account['php_version'] ?? '8.3'),
                    'ssl_enabled' => !empty($account['ssl_enabled']),
                ],
            ],
            'limits' => [
                'enabled' => true,
                'profile' => $profile,
                'cpu_quota_percent' => (int)($account['cpu_quota_percent'] ?? 100),
                'mem_high_mb' => (int)($account['mem_high_mb'] ?? 768),
                'mem_max_mb' => (int)($account['mem_max_mb'] ?? 1024),
                'entry_processes' => (int)($account['entry_processes'] ?? 20),
                'ep_status_code' => 508,
                'cage_mode' => 'systemd_landlock',
                'egress_mode' => 'restricted',
                'block_smtp_ports' => true,
            ],
            'db_users' => is_array($account['db_users'] ?? null) ? $account['db_users'] : [],
        ];
    }

    /**
     * /var/cpanel/users/ dizininden kiracı listesini okur (shell çağırmadan saf dosya okuma).
     */
    public static function listCpanelUsers(): array
    {
        $usersDir = '/var/cpanel/users';
        if (!is_dir($usersDir)) {
            return [
                ['user' => 'cpdemo1', 'domain' => 'cpdemo1.example.com', 'profile' => 'standard', 'uid' => 1001, 'gid' => 1001],
                ['user' => 'cpdemo2', 'domain' => 'cpdemo2.example.com', 'profile' => 'business', 'uid' => 1002, 'gid' => 1002],
            ];
        }

        $items = @scandir($usersDir);
        if (!is_array($items)) {
            return [];
        }

        $result = [];
        foreach ($items as $file) {
            if ($file === '.' || $file === '..' || !self::validateTenantUser($file)) {
                continue;
            }
            $raw = @file_get_contents($usersDir . '/' . $file);
            if ($raw === false) {
                continue;
            }
            $domain = $file . '.local';
            if (preg_match('/^DNS=([^\r\n]+)/m', $raw, $m)) {
                $domain = trim($m[1]);
            }
            $pw = function_exists('posix_getpwnam') ? @posix_getpwnam($file) : false;
            $result[] = [
                'user' => $file,
                'domain' => $domain,
                'profile' => 'standard',
                'uid' => is_array($pw) ? max(1, (int)$pw['uid']) : 1000,
                'gid' => is_array($pw) ? max(1, (int)$pw['gid']) : 1000,
            ];
        }
        return $result;
    }
}
