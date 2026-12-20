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
}
