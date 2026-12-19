<?php

/**
 * ZMAX Server - Plesk JSON-RPC 2.0 Unix Soket İzolasyon İstemcisi
 *
 * Sıfır shell enjeksiyonu ilkesiyle doğrudan /run/zmax/isolator.sock (0660 root:zmaxadm)
 * üzerinden zmax-isolatord servisiyle satır sonu ayrılmış JSON-RPC 2.0 haberleşmesi kurar.
 * Asla exec(), shell_exec(), system(), passthru() veya proc_open() kullanmaz.
 */
class Modules_PleskZmax_IsolationClient
{
    public const DEFAULT_SOCKET_PATH = '/run/zmax/isolator.sock';
    public const DEFAULT_TIMEOUT_SEC = 5;

    private const FORBIDDEN_USERS = [
        'root', 'daemon', 'bin', 'sys', 'sync', 'shutdown', 'halt', 'nobody',
    ];

    /** @var string */
    private $socketPath;

    /** @var int */
    private $timeoutSec;

    public function __construct(string $socketPath = self::DEFAULT_SOCKET_PATH, int $timeoutSec = self::DEFAULT_TIMEOUT_SEC)
    {
        $this->socketPath = $socketPath !== '' ? $socketPath : self::DEFAULT_SOCKET_PATH;
        $this->timeoutSec = $timeoutSec > 0 ? $timeoutSec : self::DEFAULT_TIMEOUT_SEC;
    }

    /**
     * Soket dosyasının erişilebilir olup olmadığını denetler.
     */
    public function isAvailable(): bool
    {
        return file_exists($this->socketPath) && is_readable($this->socketPath);
    }

    /**
     * JSON-RPC 2.0 çağrısı yapar.
     *
     * @param string $method
     * @param array|null $params
     * @return array
     */
    public function call(string $method, ?array $params = null): array
    {
        $method = trim($method);
        if (!preg_match('/^[a-z0-9_]+\.[a-z0-9_]+$/', $method)) {
            return [
                'ok' => false,
                'error' => ['code' => -32600, 'message' => 'Geçersiz JSON-RPC metot adı.'],
            ];
        }

        if (!$this->isAvailable()) {
            return [
                'ok' => false,
                'unavailable' => true,
                'error' => ['code' => -32001, 'message' => 'İzolasyon soketi bulunamadı: ' . $this->socketPath],
            ];
        }

        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client(
            'unix://' . $this->socketPath,
            $errno,
            $errstr,
            (float)$this->timeoutSec
        );

        if ($stream === false) {
            return [
                'ok' => false,
                'unavailable' => true,
                'error' => [
                    'code' => -32002,
                    'message' => sprintf('Unix soketine bağlanılamadı (%d): %s', $errno, $errstr),
                ],
            ];
        }

        stream_set_timeout($stream, $this->timeoutSec);

        $request = [
            'jsonrpc' => '2.0',
            'id' => uniqid('plesk_', true),
            'method' => $method,
            'params' => $params === null ? new \stdClass() : $params,
        ];

        $encoded = json_encode($request, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($encoded === false) {
            fclose($stream);
            return [
                'ok' => false,
                'error' => ['code' => -32602, 'message' => 'JSON-RPC isteği serileştirilemedi.'],
            ];
        }

        $written = @fwrite($stream, $encoded . "\n");
        if ($written === false) {
            fclose($stream);
            return [
                'ok' => false,
                'error' => ['code' => -32003, 'message' => 'Sokete veri yazılamadı.'],
            ];
        }
        @fflush($stream);

        $rawResponse = @fgets($stream, 1048576);
        fclose($stream);

        if ($rawResponse === false || trim($rawResponse) === '') {
            return [
                'ok' => false,
                'error' => ['code' => -32004, 'message' => 'Soketten boş veya zaman aşımına uğramış yanıt alındı.'],
            ];
        }

        $decoded = json_decode(trim($rawResponse), true);
        if (!is_array($decoded)) {
            return [
                'ok' => false,
                'error' => ['code' => -32700, 'message' => 'Geçersiz JSON-RPC yanıtı çözümlenemedi.'],
            ];
        }

        if (isset($decoded['error'])) {
            return [
                'ok' => false,
                'error' => $decoded['error'],
            ];
        }

        return [
            'ok' => true,
            'result' => $decoded['result'] ?? [],
        ];
    }

    /**
     * Kiracı kullanıcı adını POSIX güvenlik kurallarına göre doğrular.
     */
    public static function validateTenantUser(string $user): bool
    {
        if ($user === '' || strlen($user) > 64) {
            return false;
        }
        if (strpos($user, '..') !== false) {
            return false;
        }
        if (in_array(strtolower($user), self::FORBIDDEN_USERS, true)) {
            return false;
        }
        return (bool)preg_match('/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/', $user);
    }

    /**
     * Yol bilgisinde path traversal bulunmadığını doğrular.
     */
    public static function validateSafeAbsPath(string $path): bool
    {
        if ($path === '' || $path[0] !== '/' || strpos($path, "\0") !== false) {
            return false;
        }
        return !preg_match('#(^|/)\.\.(/|$)#', $path);
    }

    /**
     * TenantSpec sözleşmesine göre kiracıyı zmax-isolatord üzerine uygular.
     */
    public function applyTenant(array $tenantSpec): array
    {
        $user = (string)($tenantSpec['tenant_user'] ?? '');
        $homeDir = (string)($tenantSpec['home_dir'] ?? '');
        $uid = (int)($tenantSpec['tenant_uid'] ?? 0);
        $gid = (int)($tenantSpec['tenant_gid'] ?? 0);

        if (!self::validateTenantUser($user)) {
            return ['ok' => false, 'error' => ['code' => -32602, 'message' => 'Geçersiz veya yasaklı tenant_user.']];
        }
        if ($uid < 1 || $gid < 1) {
            return ['ok' => false, 'error' => ['code' => -32602, 'message' => 'tenant_uid ve tenant_gid 1 veya büyük olmalıdır (root=0 yasak).']];
        }
        if (!self::validateSafeAbsPath($homeDir)) {
            return ['ok' => false, 'error' => ['code' => -32602, 'message' => 'Geçersiz home_dir yolu.']];
        }

        return $this->call('tenant.apply', $tenantSpec);
    }

    /**
     * Kiracı izolasyonunu kaldırır.
     */
    public function removeTenant(string $tenantId): array
    {
        $tenantId = trim($tenantId);
        if (!preg_match('/^[a-zA-Z0-9_.-]{1,64}$/', $tenantId) || strpos($tenantId, '..') !== false) {
            return ['ok' => false, 'error' => ['code' => -32602, 'message' => 'Geçersiz tenant_id.']];
        }
        return $this->call('tenant.remove', ['tenant_id' => $tenantId]);
    }

    /**
     * Kiracı veya sunucu geneli LVE istatistiklerini döndürür.
     */
    public function getTenantStats(?string $tenantId = null, string $window = '15dk'): array
    {
        $params = ['window' => $window];
        if ($tenantId !== null && $tenantId !== '') {
            if (!preg_match('/^[a-zA-Z0-9_.-]{1,64}$/', $tenantId) || strpos($tenantId, '..') !== false) {
                return ['ok' => false, 'error' => ['code' => -32602, 'message' => 'Geçersiz tenant_id.']];
            }
            $params['tenant_id'] = $tenantId;
        }
        return $this->call('tenant.stats', $params);
    }

    /**
     * ClamAV motor ve imza veritabanı durumunu alır.
     */
    public function getClamAvStatus(): array
    {
        return $this->call('clamav.status', null);
    }

    /**
     * Belirtilen yol için ClamAV taraması başlatır.
     */
    public function scanClamAv(string $path, ?string $tenantUser = null, bool $autoQuarantine = true): array
    {
        if (!self::validateSafeAbsPath($path)) {
            return ['ok' => false, 'error' => ['code' => -32602, 'message' => 'Geçersiz tarama yolu.']];
        }
        $params = [
            'path' => $path,
            'recursive' => true,
            'auto_quarantine' => $autoQuarantine,
        ];
        if ($tenantUser !== null && $tenantUser !== '') {
            if (!self::validateTenantUser($tenantUser)) {
                return ['ok' => false, 'error' => ['code' => -32602, 'message' => 'Geçersiz tenant_user.']];
            }
            $params['tenant_user'] = $tenantUser;
        }
        return $this->call('clamav.scan', $params);
    }

    /**
     * ClamAV imza veritabanını freshclam üzerinden günceller.
     */
    public function updateClamAv(bool $force = false): array
    {
        return $this->call('clamav.update', ['force' => $force]);
    }

    /**
     * Canlı LVE top örneklerini çeker.
     */
    public function getLveTop(int $limit = 25): array
    {
        $limit = max(1, min(200, $limit));
        return $this->call('lvetop.sample', ['limit' => $limit]);
    }

    /**
     * Son izolasyon ve güvenlik olaylarını çeker.
     */
    public function getEventsTail(int $limit = 50): array
    {
        $limit = max(1, min(500, $limit));
        return $this->call('events.tail', ['limit' => $limit]);
    }
}
