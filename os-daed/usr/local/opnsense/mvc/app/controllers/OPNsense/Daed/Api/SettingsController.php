<?php

namespace OPNsense\Daed\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'daed';
    protected static $internalModelClass = 'OPNsense\Daed\Daed';

    public function interfacesAction()
    {
        $cfg = Config::getInstance()->object();
        $result = [];
        if (isset($cfg->interfaces)) {
            foreach ($cfg->interfaces->children() as $key => $node) {
                if ((string)$key === 'wan') {
                    continue;
                }
                if ((string)($node->enable ?? '') !== '1') {
                    continue;
                }
                $dev = (string)($node->if ?? '');
                if ($dev === '' || $dev === 'lo0') {
                    continue;
                }
                $descr = (string)($node->descr ?? strtoupper((string)$key));
                $ip = (string)($node->ipaddr ?? '');
                $subnet = (string)($node->subnet ?? '');
                $result[] = [
                    'key' => (string)$key,
                    'device' => $dev,
                    'descr' => $descr,
                    'cidr' => ($ip !== '' && $subnet !== '') ? ($ip . '/' . $subnet) : '',
                ];
            }
        }
        return ['interfaces' => $result];
    }
}
