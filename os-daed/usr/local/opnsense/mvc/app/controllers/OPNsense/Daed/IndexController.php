<?php

namespace OPNsense\Daed;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/Daed/index');
    }
}
