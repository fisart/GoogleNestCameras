<?php
declare(strict_types=1);
require_once __DIR__.'/Thermostat.php';

trait NestDashboard
{
    use NestThermostat;

    private function dashboardHook(): string
    {
        return 'google_nest_'.$this->InstanceID;
    }

    private function cameras(array $devices): array
    {
        return array_filter($devices,static function($d) {
            $protocols=$d['raw']['traits']['sdm.devices.traits.CameraLiveStream']['supportedProtocols']??null;
            return in_array($d['type']??'',['sdm.devices.types.CAMERA','sdm.devices.types.DOORBELL'],true)
                && ($protocols===null || in_array('WEB_RTC',$protocols,true));
        });
    }

    private function viewerLink(): string
    {
        if (!$this->ReadPropertyBoolean('WebEnabled')) return 'Web access disabled';
        return '<a target="_top" href="/hook/'.$this->dashboardHook().'">Google Nest · Passkey</a>';
    }

    private function healthLog(string $message): void
    {
        if (!$this->ReadPropertyBoolean('Debug')) return;
        $this->LogMessage($message,KL_MESSAGE);
        $this->SetBuffer('NestLog',substr($this->GetBuffer('NestLog').gmdate('c').' '.$message."\n",-16000));
    }

    private function recordEvent(string $device,array $events,string $at): void
    {
        $types=[];
        foreach (array_keys($events) as $name) if (preg_match('/^sdm\.devices\.events\.\w+\.(\w+)$/D',$name,$m)) $types[]=$m[1];
        if (!$types || !isset($this->GetCachedDevices()[$device])) return;
        $list=json_decode($this->ReadAttributeString('EventHistory'),true)?:[];
        array_unshift($list,['device'=>$device,'at'=>substr($at,0,40),'type'=>implode(', ',array_slice($types,0,5))]);
        $this->WriteAttributeString('EventHistory',json_encode(array_slice($list,0,100),JSON_THROW_ON_ERROR));
    }

    private function dashboardData(): array
    {
        $devices=$this->GetCachedDevices();
        $cameras=$this->cameras($devices);
        $prefs=array_column(json_decode($this->ReadPropertyString('DevicePreferences'),true)?:[],null,'Device');
        $rows=[];
        foreach ($devices as $id=>$d) {
            $pref=$prefs[$id]??[];
            if ($pref['Hidden']??false) continue;
            $traits=$d['raw']['traits']??[];
            $row=['label'=>trim($pref['Alias']??'')?:$d['label'],'kind'=>substr($d['type'],strrpos($d['type'],'.')+1),
                'order'=>$pref['Order']??0,'status'=>$traits['sdm.devices.traits.Connectivity']['status']??'UNKNOWN',
                'live'=>isset($cameras[$id]),'key'=>hash('sha256',$id),'values'=>[]];
            foreach (['Temperature'=>'ambientTemperatureCelsius','Humidity'=>'ambientHumidityPercent','ThermostatMode'=>'mode',
                'ThermostatHvac'=>'status','CameraLiveStream'=>'supportedProtocols'] as $trait=>$field) {
                $v=$traits['sdm.devices.traits.'.$trait][$field]??null;
                if ($v!==null) $row['values'][$trait]=is_array($v)?implode(', ',$v):$v;
            }
            if ($row['kind']==='THERMOSTAT') {
                $row['controls']=$this->thermostatState($traits);
                $row['validFor']=max(0,(int)$this->GetBuffer('LastSync')+max(120,2*$this->ReadPropertyInteger('AutoRefreshSeconds'))-time());
            }
            $rows[$id]=$row;
        }
        uasort($rows,static fn($a,$b)=>($a['order']<=>$b['order'])?:strnatcasecmp($a['label'],$b['label']));
        $events=[];
        foreach (json_decode($this->ReadAttributeString('EventHistory'),true)?:[] as $e)
            if (isset($rows[$e['device']])) $events[]=['label'=>$rows[$e['device']]['label'],'at'=>$e['at'],'type'=>$e['type']];
        $at=(int)$this->GetBuffer('LastSync');
        $lib=IPS_GetLibrary('{6D48D48E-3E22-4A7E-93F5-5D0F8F9A9001}');
        return ['rows'=>array_values($rows),'events'=>$events,'updated'=>$at,'stale'=>!$at || time()-$at>max(120,2*$this->ReadPropertyInteger('AutoRefreshSeconds')),
            'status'=>$this->GetStatus(),'lastError'=>$this->ReadAttributeString('LastGoogleError')!==''?'Check Google connection':'',
            'refresh'=>$this->ReadPropertyInteger('AutoRefreshSeconds'),'debug'=>$this->GetBuffer('NestLog'),
            'expiry'=>(string)GetValue($this->GetIDForIdent('AccessTokenExpiresAt')),
            'eventsConfigured'=>$this->ReadPropertyString('EventServiceAccount')!=='' && $this->ReadPropertyString('EventAudience')!=='',
            'version'=>$lib['Version'].' · '.$lib['Build'],'csrf'=>$this->csrf(intdiv(time(),1800))];
    }

    private function guidePath(): string
    {
        $id=$this->ReadPropertyInteger('DocumentationInstanceID');
        $ids=IPS_GetInstanceListByModuleID('{FBEB2EF6-8D23-49D7-A256-6D0C8D973B24}');
        if (!$id && count($ids)===1) $id=$ids[0];
        if (!$id || !in_array($id,$ids,true) || !IPS_GetProperty($id,'Enabled')) return '';
        $control=IPS_GetInstanceListByModuleID('{015A6EB8-D6E5-4B93-B496-0D3F77AE9FE1}');
        if (count($control)!==1) return '';
        $path='/hook/alarm_documentation_'.$id;
        $matches=array_filter(json_decode(IPS_GetProperty($control[0],'Hooks'),true)?:[],static fn($r)=>$r['Hook']===$path);
        return count($matches)===1 && (int)reset($matches)['TargetID']===$id?$path.'#google-nest':'';
    }

    private function dashboardRequest(string $action): void
    {
        switch ($action) {
            case 'page':
                if (isset($_GET['camera'])) {
                    foreach ($this->cameras($this->GetCachedDevices()) as $id=>$device) {
                        if (hash('sha256',$id)!==$_GET['camera']) continue;
                        header('Content-Type: text/html; charset=utf-8');
                        echo $this->RenderViewerHtml($id);
                        return;
                    }
                    http_response_code(404); return;
                }
                $html=strtr(file_get_contents(__DIR__.'/dashboard.html'),['@@nonce@@'=>$this->nonce,'@@guide@@'=>$this->guidePath()]);
                header('Content-Type: text/html; charset=utf-8');
                echo AFSystemPortalNavigationV1::inject($html,$this->ReadPropertyInteger('VaultInstanceID'),$this->ReadPropertyInteger('PortalInstanceID'));
                return;
            case 'state': $this->SendJson($this->dashboardData()); return;
            case 'thermostat': $this->SendJson($this->applyThermostat($_POST)); return;
            case 'export':
                header('Content-Disposition: attachment; filename="nest-config.json"');
                header('Content-Type: application/json'); echo $this->ExportConfiguration(); return;
            case 'preview':
                $this->SendJson(json_decode($this->PreviewConfigurationImport($_POST['json']??''),true)); return;
            case 'import':
                $this->ImportConfiguration($_POST['json']??'',$_POST['confirmation']??'');
                $this->SendJson(['disabled'=>true]); return;
            case 'clearLog': $this->SetBuffer('NestLog',''); $this->SendJson(['ok'=>true]); return;
            default: http_response_code(404);
        }
    }

    private function addConsoleControls(array $form): array
    {
        $items=[];
        foreach (['Enabled'=>'Enable module','WebEnabled'=>'Enable passkey web pages','UseVaultTokens'=>'Use migrated server-local grant'] as $key=>$caption)
            $items[]=['type'=>'CheckBox','name'=>$key,'caption'=>$caption];
        foreach (['PortalInstanceID'=>'Portal','DocumentationInstanceID'=>'Dokumentation','BackupInstanceID'=>'Configuration Backup'] as $key=>$caption)
            $items[]=['type'=>'SelectInstance','name'=>$key,'caption'=>$caption];
        foreach (['GlobalClientRecord'=>'Global client record (optional)','EventAudience'=>'Pub/Sub audience','EventServiceAccount'=>'Pub/Sub service account'] as $key=>$caption)
            $items[]=['type'=>'ValidationTextBox','name'=>$key,'caption'=>$caption];
        $options=[];
        foreach ($this->GetCachedDevices() as $id=>$d) $options[]=['caption'=>$d['label'],'value'=>$id];
        $items[]=['type'=>'List','name'=>'DevicePreferences','caption'=>'Device preferences','rowCount'=>5,'add'=>true,'delete'=>true,
            'columns'=>[
                ['name'=>'Device','caption'=>'Device','width'=>'auto','add'=>'','edit'=>['type'=>'Select','options'=>$options]],
                ['name'=>'Alias','caption'=>'Display name','width'=>'180px','add'=>'','edit'=>['type'=>'ValidationTextBox']],
                ['name'=>'Order','caption'=>'Order','width'=>'90px','add'=>0,'edit'=>['type'=>'NumberSpinner']],
                ['name'=>'Hidden','caption'=>'Hide','width'=>'80px','add'=>false,'edit'=>['type'=>'CheckBox']]]];
        array_unshift($form['elements'],['type'=>'ExpansionPanel','caption'=>'Dashboard · /hook/'.$this->dashboardHook(),'items'=>$items]);
        $form['actions'][]=['type'=>'ExpansionPanel','caption'=>'Configuration & recovery','items'=>[
            ['type'=>'Button','caption'=>'Check configuration','onClick'=>'echo NESTCAM_CheckConfiguration($id);'],
            ['type'=>'Button','caption'=>'Export JSON','onClick'=>'echo NESTCAM_ExportConfiguration($id);'],
            ['type'=>'ValidationTextBox','name'=>'ImportJSON','caption'=>'Configuration JSON'],
            ['type'=>'Button','caption'=>'Preview changes','onClick'=>'echo NESTCAM_PreviewConfigurationImport($id,$ImportJSON);'],
            ['type'=>'ValidationTextBox','name'=>'Confirmation','caption'=>'Preview confirmation hash'],
            ['type'=>'Button','caption'=>'Apply reviewed import (disables module)','onClick'=>'NESTCAM_ImportConfiguration($id,$ImportJSON,$Confirmation);'],
            ['type'=>'Button','caption'=>'Migrate master tokens','confirm'=>'Have all consumers of the old token variables been migrated?',
                'onClick'=>'NESTCAM_MigrateMasterTokens($id);']]];
        return $form;
    }
}
