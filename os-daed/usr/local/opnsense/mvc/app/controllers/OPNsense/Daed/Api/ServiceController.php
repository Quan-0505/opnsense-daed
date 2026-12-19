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
            'status' => 'stopped',
            'running' => false,
            'error' => 'failed to read daed telemetry',
        ];
    }

    public function startAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $backend->configdRun('template reload OPNsense/Daed');
            $out = trim((string)$backend->configdRun('daed start'));
            return ['status' => 'ok', 'output' => $out];
        }
        return ['status' => 'failed'];
    }

    public function stopAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $out = trim((string)$backend->configdRun('daed stop'));
            return ['status' => 'ok', 'output' => $out];
        }
        return ['status' => 'failed'];
    }

    public function restartAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $backend->configdRun('template reload OPNsense/Daed');
            $out = trim((string)$backend->configdRun('daed restart'));
            return ['status' => 'ok', 'output' => $out];
        }
        return ['status' => 'failed'];
    }

    public function reloadAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $backend->configdRun('template reload OPNsense/Daed');
            $out = trim((string)$backend->configdRun('daed reload'));
            return ['status' => 'ok', 'output' => $out];
        }
        return ['status' => 'failed'];
    }

    public function reconfigureAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $backend->configdRun('template reload OPNsense/Daed');
            $backend->configdRun('filter reload');
            $out = trim((string)$backend->configdRun('daed reconfigure'));
            return ['status' => 'ok', 'output' => $out];
        }
        return ['status' => 'failed'];
    }

    public function diagnoseAction()
    {
        $backend = new Backend();
        $raw = trim((string)$backend->configdRun('daed diagnose'));
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) {
            return $decoded;
        }
        return ['ok' => false, 'checks' => [], 'raw' => $raw];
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
