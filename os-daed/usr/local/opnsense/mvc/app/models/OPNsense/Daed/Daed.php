<?php

namespace OPNsense\Daed;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class Daed extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $value = (string)$this->general->route_keep;
        $nets = $value === '' ? [] : explode(',', $value);
        if (count($nets) > 512 || strlen($value) > 3000) {
            $messages->appendMessage(new Message('联动例外最多 512 项、3000 个字符', 'general.route_keep'));
            return $messages;
        }
        foreach ($nets as $net) {
            $parts = explode('/', $net, 2);
            $bits = $parts[1] ?? '32';
            if (filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false ||
                !preg_match('/^(?:[1-9]|[12][0-9]|3[0-2])$/D', $bits) ||
                (ip2long($parts[0]) & ((1 << (32 - (int)$bits)) - 1)) !== 0) {
                $messages->appendMessage(new Message('请填写有效 IPv4 或对齐的网段，多个地址用逗号分隔', 'general.route_keep'));
                break;
            }
        }
        return $messages;
    }
}
