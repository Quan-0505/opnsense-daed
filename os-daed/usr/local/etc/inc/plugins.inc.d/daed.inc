<?php

function daed_enabled()
{
    global $config;
    return isset($config['OPNsense']['Daed']['general']['enabled'])
        && (string)$config['OPNsense']['Daed']['general']['enabled'] === '1';
}

function daed_services()
{
    $services = [];
    if (daed_enabled()) {
        $services[] = [
            'description' => gettext('Rust DAED'),
            'configd' => [
                'restart' => ['daed restart'],
                'start' => ['daed start'],
                'stop' => ['daed stop'],
            ],
            'name' => 'daed',
            'pidfile' => '/var/run/daed/daed.pid',
        ];
    }
    return $services;
}

function daed_configure()
{
    return [
        'bootup' => ['daed_configure_do'],
        'local' => ['daed_configure_sync_pf'],
        'newwanip' => ['daed_configure_wan_change'],
    ];
}

function daed_configure_do($verbose = false)
{
    if (daed_enabled()) {
        configd_run('template reload OPNsense/Daed');
        configd_run('daed start');
        configd_run('daed sweep-states');
    }
}

function daed_configure_sync_pf($verbose = false)
{
    if (daed_enabled()) {
        configd_run('daed sync-pf');
    }
}

function daed_configure_wan_change($verbose = false)
{
    if (daed_enabled()) {
        configd_run('daed sync-pf');
        configd_run('daed sweep-states');
    }
}

function daed_firewall($fw)
{
    // 始终挂入轻量顶部锚点；服务未启动时锚点为空零开销，启停只刷锚点不重载整机防火墙
    $fw->registerAnchor('daed', 'fw', 0, 'head');
}
