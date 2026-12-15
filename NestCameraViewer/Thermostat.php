<?php
declare(strict_types=1);

trait NestThermostat
{
    private function thermostatState(array $traits): array
    {
        $prefix='sdm.devices.traits.';
        $mode=$traits[$prefix.'ThermostatMode']??[];
        $eco=$traits[$prefix.'ThermostatEco']??[];
        $targets=$traits[$prefix.'ThermostatTemperatureSetpoint']??[];
        $fan=$traits[$prefix.'Fan']??[];
        $state=[
            'mode'=>$mode['mode']??null,
            'modes'=>array_values(array_intersect(['HEAT','COOL','HEATCOOL','OFF'],$mode['availableModes']??[])),
            'eco'=>$eco['mode']??null,
            'ecoModes'=>array_values(array_intersect(['MANUAL_ECO','OFF'],$eco['availableModes']??[])),
            'fan'=>$fan['timerMode']??null,
            'until'=>$fan['timerTimeout']??null,
            'heat'=>$targets['heatCelsius']??null,
            'cool'=>$targets['coolCelsius']??null
        ];
        $state['revision']=hash('sha256',json_encode($state,JSON_THROW_ON_ERROR));
        return $state;
    }

    private function thermostatCommand(array $state,array $form): ?array
    {
        $operation=$form['operation']??'';
        $value=$form['value']??'';
        $mode=$state['mode'];
        if (!is_string($value) || !in_array($mode,$state['modes'],true)) return null;
        if ($operation==='fan') {
            if ($state['fan']==='ON' && $value==='OFF') return ['Fan.SetTimer',['timerMode'=>'OFF']];
            if ($state['fan']==='OFF' && in_array($value,['15','30','60','120'],true))
                return ['Fan.SetTimer',['timerMode'=>'ON','duration'=>((int)$value*60).'s']];
            return null;
        }
        if ($operation==='eco' && $state['eco']!==$value && in_array($state['eco'],$state['ecoModes'],true)
            && in_array($value,$state['ecoModes'],true) && ($mode!=='OFF' || $value==='OFF'))
            return ['ThermostatEco.SetMode',['mode'=>$value]];
        if (($state['eco']??'OFF')!=='OFF' || ($state['eco']===null && $state['ecoModes'])) return null;
        if ($operation==='mode' && $value!==$mode && in_array($value,$state['modes'],true))
            return ['ThermostatMode.SetMode',['mode'=>$value]];
        if ($operation!=='target' || $mode==='OFF') return null;
        $params=[];
        foreach (['heat','cool'] as $key) {
            if ($mode!=='HEATCOOL' && $mode!==strtoupper($key)) continue;
            $v=$form[$key]??null;
            if (!is_numeric($state[$key]) || !is_string($v) || !preg_match('/^\d{1,2}(?:\.\d{1,2})?$/D',$v)
                || (float)$v<9 || (float)$v>32) return null;
            $params[$key.'Celsius']=(float)$v;
        }
        if ($mode==='HEATCOOL' && $params['heatCelsius']>=$params['coolCelsius']) return null;
        $suffix=['HEAT'=>'SetHeat','COOL'=>'SetCool','HEATCOOL'=>'SetRange'][$mode];
        return ['ThermostatTemperatureSetpoint.'.$suffix,$params];
    }

    private function thermostatMatches(array $state,string $command,array $params): bool
    {
        if ($command==='ThermostatMode.SetMode') return $state['mode']===$params['mode'];
        if ($command==='ThermostatEco.SetMode') return $state['eco']===$params['mode'];
        if ($command==='Fan.SetTimer') {
            if ($state['fan']!==$params['timerMode']) return false;
            return $state['fan']==='OFF' || abs((int)strtotime($state['until']??'')-time()-(int)$params['duration'])<=60;
        }
        foreach ($params as $field=>$target) {
            $actual=$state[$field==='heatCelsius'?'heat':'cool'];
            if (!is_numeric($actual) || abs($actual-$target)>0.05) return false;
        }
        return true;
    }

    private function readThermostat(string $id): ?array
    {
        $device=$this->FetchSingleDevice($id);
        if (($device['raw']['name']??'')!==$id || ($device['type']??'')!=='sdm.devices.types.THERMOSTAT') return null;
        $devices=$this->GetCachedDevices();
        if (!isset($devices[$id])) return null;
        $devices[$id]=$device;
        $this->WriteAttributeString('CachedDevicesJson',json_encode($devices,JSON_THROW_ON_ERROR));
        $this->UpdateSingleDeviceValues($id,$device);
        $traits=$device['raw']['traits']??[];
        if (($traits['sdm.devices.traits.Connectivity']['status']??'')!=='ONLINE') return null;
        return $this->thermostatState($traits);
    }

    private function applyThermostat(array $form): array
    {
        $blocked=['result'=>'blocked'];
        $lock='NESTCAM.Thermostat.'.$this->InstanceID;
        if (!IPS_SemaphoreEnter($lock,100)) return $blocked;
        $sent=false;
        try {
            $at=(int)$this->GetBuffer('LastSync');
            if (!$this->ReadPropertyBoolean('Enabled') || !$this->ReadPropertyBoolean('WebEnabled')
                || IPS_HasChanges($this->InstanceID) || $this->GetStatus()!==102 || !$at || $at>time()
                || time()-$at>max(120,2*$this->ReadPropertyInteger('AutoRefreshSeconds'))) return $blocked;
            $prefs=array_column(json_decode($this->ReadPropertyString('DevicePreferences'),true)?:[],null,'Device');
            foreach ($this->GetCachedDevices() as $id=>$device) {
                if (($device['type']??'')!=='sdm.devices.types.THERMOSTAT' || ($prefs[$id]['Hidden']??false)
                    || hash('sha256',$id)!==($form['key']??null)) continue;
                $traits=$device['raw']['traits']??[];
                if (($traits['sdm.devices.traits.Connectivity']['status']??'')!=='ONLINE') return $blocked;
                $cached=$this->thermostatState($traits);
                if ($cached['revision']!==($form['revision']??null)) return ['result'=>'changed'];
                $command=$this->thermostatCommand($cached,$form);
                if (!$command || $this->thermostatMatches($cached,...$command)) return $blocked;
                $fresh=$this->readThermostat($id);
                if (!$fresh) return $blocked;
                if ($fresh['revision']!==$cached['revision']) return ['result'=>'changed'];
                [$name,$params]=$command;
                $sent=true;
                $reply=$this->GoogleRequest('https://smartdevicemanagement.googleapis.com/v1/'.$id.':executeCommand',
                    'POST',['command'=>'sdm.devices.commands.'.$name,'params'=>$params]);
                $code=(int)($reply['httpCode']??0);
                if ($code>=400 && $code<500) return ['result'=>'rejected'];
                $after=$this->readThermostat($id);
                if ($code===200 && $after && $this->thermostatMatches($after,$name,$params)) return ['result'=>'confirmed'];
                return ['result'=>'unconfirmed'];
            }
            return $blocked;
        } catch (Throwable $e) {
            return ['result'=>$sent?'unconfirmed':'blocked'];
        } finally {
            IPS_SemaphoreLeave($lock);
        }
    }
}
