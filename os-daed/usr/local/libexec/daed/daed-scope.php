<?php

// Only run via the privileged helper. No HTTP entry point or arbitrary model paths.
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');

if (PHP_SAPI !== 'cli') {
    exit(1);
}
$request = json_decode(stream_get_contents(STDIN), true, 16, JSON_THROW_ON_ERROR);
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
try {
    $model = new \OPNsense\Daed\Daed();
    foreach (['scope_mode', 'include_sources', 'exclude_sources'] as $name) {
        $current = (string)$model->general->{$name};
        if ($name === 'scope_mode' && $current === '') {
            $current = 'legacy';
        }
        if (!array_key_exists($name, $request['before']) ||
            !array_key_exists($name, $request['after']) ||
            $current !== $request['before'][$name]) {
            throw new \RuntimeException('The scope has changed');
        }
        $model->general->{$name} = $request['after'][$name];
    }
    if (count($model->performValidation())) {
        throw new \RuntimeException('Invalid scope');
    }
    $model->serializeToConfig();
    $config->save('Rust DAED - confirm or restore verified LAN scope');
    echo "SCOPE_SAVED\n";
} finally {
    $config->unlock();
}
