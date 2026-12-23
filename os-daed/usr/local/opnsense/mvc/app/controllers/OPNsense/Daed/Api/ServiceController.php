<?php

namespace OPNsense\Daed\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\Daed\Daed';
    protected static $internalServiceTemplate = 'OPNsense/Daed';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'daed';

    public function statusAction()
    {
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed telemetry'));
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) {
            return $decoded;
        }
        return [
            'status' => 'unknown',
            'running' => false,
            'error' => 'failed to read daed telemetry',
        ];
    }

    private function serviceChange($action)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        if ($action !== 'stop') {
            $response = trim((string)$backend->configdRun('template reload OPNsense/Daed'));
            if ($response !== 'OK') {
                return ['status' => 'failed', 'stage' => 'template'];
            }
        }
        $out = trim((string)$backend->configdRun('daed ' . $action));
        $state = $this->statusAction();
        $expectedStop = $action === 'stop' || ($action === 'reconfigure' && isset($state['enabled']) && !$state['enabled']);
        $marker = $expectedStop ? 'DAED_OK_STOPPED' : 'DAED_OK_STARTED';
        if ($action === 'reload' && strpos($out, 'DAED_OK_RELOADED') !== false) {
            $marker = 'DAED_OK_RELOADED';
        }
        $verified = $expectedStop
            ? ($state['status'] ?? '') === 'stopped'
            : in_array($state['status'] ?? '', ['running', 'observe'], true);
        $success = $verified && in_array($marker, preg_split('/\R/', $out), true);
        return ['status' => $success ? 'ok' : 'failed', 'stage' => 'readback', 'state' => $state['status'] ?? 'unknown'];
    }

    public function startAction()
    {
        return $this->serviceChange('start');
    }

    public function stopAction()
    {
        return $this->serviceChange('stop');
    }

    public function restartAction()
    {
        return $this->serviceChange('restart');
    }

    public function reloadAction()
    {
        return $this->serviceChange('reload');
    }

    public function reconfigureAction()
    {
        return $this->serviceChange('reconfigure');
    }

    private function scopeChange($action)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        if ($action === 'trial' || $action === 'plan') {
            $data = [];
            foreach (['scope_mode', 'include_sources', 'exclude_sources'] as $key) {
                $value = $this->request->getPost($key);
                if (!is_string($value) || strlen($value) > 3000) {
                    return ['status' => 'failed'];
                }
                $data[$key] = $value;
            }
            $param = rtrim(strtr(base64_encode(json_encode($data)), '+/', '-_'), '=');
        } else {
            $param = $this->request->getPost('id');
            if (!is_string($param) || !preg_match('/^[0-9a-f]{32}$/D', $param)) {
                return ['status' => 'failed'];
            }
        }
        $backend = new Backend();
        $raw = $backend->configdpRun('daed ' . $action, [$param]);
        $result = json_decode((string)$raw, true);
        return is_array($result) ? $result : ['status' => 'unverified'];
    }

    public function planAction()
    {
        return $this->scopeChange('plan');
    }

    public function trialAction()
    {
        return $this->scopeChange('trial');
    }

    public function confirmAction()
    {
        return $this->scopeChange('confirm');
    }

    public function revertAction()
    {
        return $this->scopeChange('revert');
    }

    private function routeChange($action)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $data = json_decode((string)$backend->configdRun('daed ' . $action), true);
        return is_array($data) ? $data : ['status' => 'unverified'];
    }

    public function routePreviewAction()
    {
        return $this->routeChange('route-preview');
    }

    public function routeSyncAction()
    {
        return $this->routeChange('route-sync');
    }

    public function routeRestoreAction()
    {
        return $this->routeChange('route-restore');
    }

    public function diagnoseAction()
    {
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed diagnose'));
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) {
            return $decoded;
        }
        return ['ok' => false, 'status' => 'unknown', 'checks' => []];
    }

    public function logsAction()
    {
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed logs'));
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) {
            return $decoded;
        }
        return ['entries' => []];
    }

    public function upgradeStatusAction()
    {
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed upgrade-status'));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'unknown', 'backups' => []];
    }

    public function upgradeTrialAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $pkgPath = $this->request->getPost('pkg_path');
        $timeout = (int)($this->request->getPost('timeout') ?: 180);
        if (!is_string($pkgPath) || strlen($pkgPath) < 6 || strlen($pkgPath) > 512 || !preg_match('/\.pkg$/D', $pkgPath)) {
            return ['status' => 'failed', 'error' => 'invalid package path'];
        }
        $timeout = max(30, min($timeout, 900));
        $param = rtrim(strtr(base64_encode(json_encode(['pkg_path' => $pkgPath, 'timeout' => $timeout])), '+/', '-_'), '=');
        $backend = new Backend();
        $raw = trim((string)$backend->configdpRun('daed upgrade-trial', [$param]));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'unverified'];
    }

    public function upgradeConfirmAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $id = $this->request->getPost('id');
        if (!is_string($id) || !preg_match('/^[0-9a-f]{32}$/D', $id)) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $raw = trim((string)$backend->configdpRun('daed upgrade-confirm', [$id]));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'unverified'];
    }

    public function upgradeRevertAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $target = (string)($this->request->getPost('target') ?? '');
        if ($target !== '' && !preg_match('/^(?:[0-9a-f]{32}|os-daed-[0-9A-Za-z._+,-]+\.pkg)$/D', $target)) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $raw = trim((string)$backend->configdpRun('daed upgrade-revert', [$target]));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'unverified'];
    }

    public function migratePreviewAction()
    {
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed migrate-preview'));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'failed', 'items' => []];
    }

    public function migrateApplyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed migrate-apply'));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'failed', 'items' => []];
    }

    public function upgradeUploadAction()
    {
        if (!$this->request->isPost() || !$this->request->hasFiles()) {
            return ['status' => 'failed', 'error' => 'missing uploaded .pkg file'];
        }
        $files = $this->request->getUploadedFiles();
        if (empty($files)) {
            return ['status' => 'failed', 'error' => 'no file received'];
        }
        $file = $files[0];
        $origName = basename((string)$file->getName());
        $size = (int)$file->getSize();
        if (!preg_match('/^os-daed-[0-9A-Za-z._+,-]{1,48}\.pkg$/D', $origName)) {
            return ['status' => 'failed', 'error' => 'filename must match os-daed-<version>.pkg'];
        }
        if ($size < 512 || $size > 64 * 1024 * 1024) {
            return ['status' => 'failed', 'error' => 'package file size must be between 512 B and 64 MiB'];
        }
        $existing = glob('/tmp/os-daed-upload-*.pkg') ?: [];
        if (count($existing) >= 3) {
            usort($existing, function ($a, $b) {
                return filemtime($b) <=> filemtime($a);
            });
            foreach (array_slice($existing, 2) as $old) {
                @unlink($old);
            }
        }
        $dest = '/tmp/os-daed-upload-' . bin2hex(random_bytes(6)) . '.pkg';
        if (!$file->moveTo($dest)) {
            return ['status' => 'failed', 'error' => 'failed to stage uploaded package'];
        }
        @chmod($dest, 0600);
        $backend = new Backend();
        $raw = trim((string)$backend->configdpRun('daed upgrade-inspect', [$dest]));
        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || ($decoded['status'] ?? '') !== 'ok') {
            @unlink($dest);
            return is_array($decoded) ? $decoded : ['status' => 'failed', 'error' => 'package integrity check failed'];
        }
        return $decoded;
    }

    public function upgradeCheckAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $sourceUrl = trim((string)($this->request->getPost('source_url') ?? ''));
        if ($sourceUrl !== '' && (strlen($sourceUrl) > 1024 || !preg_match('/^https:\/\/\S+$/D', $sourceUrl))) {
            return ['status' => 'failed', 'error' => 'source URL must start with https://'];
        }
        $param = '';
        if ($sourceUrl !== '') {
            $param = rtrim(strtr(base64_encode(json_encode(['source_url' => $sourceUrl])), '+/', '-_'), '=');
        }
        $backend = new Backend();
        $raw = trim((string)$backend->configdpRun('daed upgrade-check', [$param]));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'failed', 'error' => 'unable to query remote update source'];
    }

    public function upgradeFetchAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $dlUrl = trim((string)($this->request->getPost('download_url') ?? ''));
        $sha = trim((string)($this->request->getPost('expected_sha256') ?? ''));
        if (strlen($dlUrl) < 12 || strlen($dlUrl) > 1024 || !preg_match('/^https:\/\/\S+$/D', $dlUrl)) {
            return ['status' => 'failed', 'error' => 'invalid HTTPS download URL'];
        }
        if ($sha !== '' && !preg_match('/^[0-9a-fA-F]{64}$/D', $sha)) {
            return ['status' => 'failed', 'error' => 'invalid SHA-256 digest'];
        }
        $param = rtrim(strtr(base64_encode(json_encode([
            'download_url' => $dlUrl,
            'expected_sha256' => strtolower($sha),
        ])), '+/', '-_'), '=');
        $backend = new Backend();
        $raw = trim((string)$backend->configdpRun('daed upgrade-fetch', [$param]));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'failed', 'error' => 'failed to download or verify remote package'];
    }

    public function lanHostsAction()
    {
        $clientIp = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
        if (!filter_var($clientIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $clientIp = '';
        }
        $backend = new Backend();
        $raw = trim((string)$backend->configdpRun('daed lan-hosts', [$clientIp]));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'failed', 'hosts' => [], 'count' => 0];
    }

    public function healthAction()
    {
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed health'));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['ok' => false, 'level' => 'fail', 'status' => 'unknown'];
    }

    public function sweepStatesAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $dry = (string)($this->request->getPost('dry_run') ?? '0') === '1';
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun($dry ? 'daed sweep-states-dry' : 'daed sweep-states'));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'failed'];
    }

    public function traceRouteAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $target = trim((string)($this->request->getPost('target') ?? ''));
        $clientIp = trim((string)($this->request->getPost('client_ip') ?? ''));
        $proto = strtolower(trim((string)($this->request->getPost('proto') ?? 'tcp')));
        $port = (int)($this->request->getPost('port') ?: 443);
        if (strlen($target) < 1 || strlen($target) > 255) {
            return ['status' => 'failed', 'error' => 'invalid target'];
        }
        if ($clientIp !== '' && !filter_var($clientIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return ['status' => 'failed', 'error' => 'client_ip must be a valid IPv4 address'];
        }
        if (!in_array($proto, ['tcp', 'udp'], true)) {
            $proto = 'tcp';
        }
        $port = max(1, min($port, 65535));
        $param = rtrim(strtr(base64_encode(json_encode([
            'target' => $target,
            'client_ip' => $clientIp,
            'proto' => $proto,
            'port' => $port,
        ])), '+/', '-_'), '=');
        $backend = new Backend();
        $raw = trim((string)$backend->configdpRun('daed trace-route', [$param]));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'failed', 'error' => 'trace failed'];
    }

    public function ruleLintAction()
    {
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed rule-lint'));
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : ['status' => 'failed', 'rules' => ['findings' => []], 'doh_dot' => ['clients' => []]];
    }

    public function sessionTokenAction()
    {
        $dbPath = '/usr/local/etc/daed/daed.db';
        if (!is_readable($dbPath)) {
            return ['status' => 'failed', 'error' => 'daed.db unreadable'];
        }
        try {
            $db = new \SQLite3($dbPath, SQLITE3_OPEN_READONLY);
            $row = $db->querySingle('SELECT username, jwt_secret FROM users ORDER BY id ASC LIMIT 1', true);
            $db->close();
        } catch (\Throwable $e) {
            return ['status' => 'failed', 'error' => 'sqlite error'];
        }
        if (!is_array($row) || empty($row['username']) || empty($row['jwt_secret'])) {
            return ['status' => 'failed', 'error' => 'no user found'];
        }
        $b64u = static function (string $data): string {
            return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
        };
        $now = time();
        $hdr = $b64u(json_encode(['alg' => 'HS256', 'typ' => 'JWT'], JSON_UNESCAPED_SLASHES));
        $pld = $b64u(json_encode([
            'sub' => (string)$row['username'],
            'iat' => $now,
            'exp' => $now + 86400,
        ], JSON_UNESCAPED_SLASHES));
        $sig = $b64u(hash_hmac('sha256', $hdr . '.' . $pld, (string)$row['jwt_secret'], true));
        return ['status' => 'ok', 'token' => $hdr . '.' . $pld . '.' . $sig];
    }
}
