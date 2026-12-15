<?php
declare(strict_types=1);

trait NestConfiguration
{
    private const MODULE_ID = '{A3F4E3E9-5F8A-4C55-9D2D-7C6B9F421001}';
    private const FORMAT = 'NestCameraViewer.v1';
    private const JSON_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION;
    private const FIELDS = [
        'boolean'=>['Enabled','WebEnabled','IsTokenMaster','AutoExtend','Debug','UseVaultTokens'],
        'integer'=>['VaultInstanceID','ExternalAccessTokenVariableID','ExternalRefreshTokenVariableID',
            'AutoRefreshSeconds','MotionPulseSeconds','PortalInstanceID','DocumentationInstanceID','BackupInstanceID'],
        'string'=>['ViewerAuthIdent','OAuthConnectionIdent','OAuthSetupConnectionName','OAuthSetupProjectID',
            'OAuthSetupEnterpriseID','OAuthSetupClientID','OAuthSetupRedirectURI','OAuthSetupScope','SelectedDeviceName',
            'HookName','ManualEventDeviceMappings','DevicePreferences','EventAudience','EventServiceAccount','GlobalClientRecord']
    ];

    private static function sorted(array $a): array
    {
        if (!array_is_list($a)) ksort($a, SORT_STRING);
        foreach ($a as $k=>$v) if (is_array($v)) $a[$k] = self::sorted($v);
        return $a;
    }

    private static function fingerprint(array $a): string
    {
        return hash('sha256', json_encode(self::sorted($a), self::JSON_FLAGS));
    }

    private static function parseSettings(array $doc): array
    {
        if (($doc['format'] ?? '') !== self::FORMAT || !is_array($doc['settings'] ?? null) || count($doc)!==2)
            throw new InvalidArgumentException('Unsupported Nest format.');
        $p = $doc['settings'];
        $keys = [];
        foreach (self::FIELDS as $type=>$names) foreach ($names as $name) {
            $keys[]=$name;
            if (gettype($p[$name] ?? null)!==$type) throw new InvalidArgumentException('Missing or invalid field '.$name);
            if ($type==='integer' && ($p[$name]<0 || $p[$name]>86400)) throw new InvalidArgumentException('Invalid number '.$name);
            if ($type==='string' && strlen($p[$name])>262144) throw new InvalidArgumentException('Oversize field '.$name);
        }
        if (array_diff(array_keys($p),$keys)) throw new InvalidArgumentException('Unexpected settings.');
        if (!preg_match('/^[a-zA-Z0-9_-]{0,100}$/D',$p['HookName']) || ($p['AutoRefreshSeconds']>0 && $p['AutoRefreshSeconds']<30))
            throw new InvalidArgumentException('Invalid viewer hook or refresh interval.');
        foreach (['OAuthConnectionIdent','GlobalClientRecord'] as $key) {
            if ($key==='GlobalClientRecord' && $p[$key]==='') continue;
            if (!preg_match('~^[\pL\pN _.-]+(?:/[\pL\pN _.-]+)+$~uD',$p[$key]) || str_starts_with($p[$key],'__'))
                throw new InvalidArgumentException('Invalid secret reference.');
        }
        foreach (['ManualEventDeviceMappings','DevicePreferences'] as $field) {
            $rows=json_decode($p[$field],true,12,JSON_THROW_ON_ERROR);
            if (!is_array($rows) || !array_is_list($rows) || count($rows)>500) throw new InvalidArgumentException('Expected a list.');
            $seen=[];
            $required=$field==='DevicePreferences'?['Device','Alias','Hidden','Order']:['EventDeviceID','MappedDeviceID'];
            foreach ($rows as $row) {
                if (!is_array($row) || count($row)!==count($required)) throw new InvalidArgumentException('Invalid device row.');
                foreach ($required as $key) {
                    $v=$row[$key]??null;
                    if ($key==='Order'?(!is_int($v)||abs($v)>9999):($key==='Hidden'?!is_bool($v):
                        (!is_string($v)||strlen($v)>1024||($key!=='Alias' && trim($v)===''))))
                        throw new InvalidArgumentException('Invalid device field '.$key);
                }
                if (isset($seen[$row[$required[0]]])) throw new InvalidArgumentException('Duplicate device.');
                $seen[$row[$required[0]]]=true;
            }
        }
        return $p;
    }

    private function nativePayload(array $raw): array
    {
        $settings=array_intersect_key($raw,array_flip(array_merge(...array_values(self::FIELDS))));
        $doc=['format'=>self::FORMAT,'settings'=>$settings];
        self::parseSettings($doc);
        return $doc;
    }

    private function savedProperties(): array
    {
        return json_decode(IPS_GetConfiguration($this->InstanceID),true,32,JSON_THROW_ON_ERROR);
    }

    public function ExportConfiguration(): string
    {
        return json_encode($this->nativePayload($this->savedProperties()),self::JSON_FLAGS|JSON_PRETTY_PRINT);
    }

    public function ExportConfigurationBackup(): string
    {
        $raw=$this->savedProperties();
        return json_encode(['schema'=>'Symcon.ConfigurationBackup.v1','format'=>self::FORMAT,
            'moduleID'=>self::MODULE_ID,'payload'=>$this->nativePayload($raw),
            'sourceHash'=>self::fingerprint(['properties'=>$raw,'attributes'=>[]]),'attributeNames'=>[],
            'restoreMode'=>'manual-native-import','exclusions'=>['Credentials, codes, tokens, vault data, sessions, caches, logs and event history'],
            'notes'=>['Review dependencies and reauthorize before enabling. Authentication always requires a native session.']],self::JSON_FLAGS);
    }

    public function ValidateConfigurationBackup(string $JSON): string
    {
        $doc=[]; $issues=[];
        try {
            if (strlen($JSON)>1048576) throw new InvalidArgumentException();
            $doc=json_decode($JSON,true,32,JSON_THROW_ON_ERROR);
            self::parseSettings($doc);
        } catch (Throwable $e) { $issues[]='Invalid format, property, mapping or size.'; }
        return json_encode(['schema'=>'Symcon.ConfigurationBackupValidation.v1','scope'=>'format','valid'=>!$issues,
            'payloadHash'=>self::fingerprint(is_array($doc)?$doc:[]),'issues'=>$issues,
            'checks'=>['Schema, setting types, references and device rows'],'notes'=>['Target dependencies require local review.']],self::JSON_FLAGS);
    }

    private function reviewedSettings(string $json): array
    {
        if (strlen($json)>1048576 || IPS_HasChanges($this->InstanceID)) throw new RuntimeException('Apply or discard edits before importing. Maximum 1 MiB.');
        $p=self::parseSettings(json_decode($json,true,32,JSON_THROW_ON_ERROR));
        $p['Enabled']=$p['WebEnabled']=$p['Debug']=false;
        $p['AuthMode']=2;
        $p['OAuthSetupClientSecret']=$p['BootstrapAuthorizationCode']='';
        return $p;
    }

    private function dependencyIssues(array $p): array
    {
        $issues=[];
        foreach (['VaultInstanceID'=>[self::BACKEND,self::ADAPTER],
            'PortalInstanceID'=>['{922E5A10-A048-463D-A973-97B4BBD9096B}'],
            'DocumentationInstanceID'=>['{FBEB2EF6-8D23-49D7-A256-6D0C8D973B24}'],
            'BackupInstanceID'=>['{0E51F4D8-5A8C-46B3-8F77-610C3F9493AC}']] as $key=>$types) {
            $id=$p[$key];
            if (!$id && $key!=='VaultInstanceID') continue;
            if (!$id || !IPS_InstanceExists($id) || !in_array(strtoupper(IPS_GetInstance($id)['ModuleInfo']['ModuleID']),$types,true))
                $issues[]='Review '.$key;
        }
        if (!$p['IsTokenMaster']) foreach (['ExternalAccessTokenVariableID','ExternalRefreshTokenVariableID'] as $key)
            if (!IPS_VariableExists($p[$key])) $issues[]='Review '.$key;
        $known=$this->GetCachedDevices();
        if (!in_array($p['SelectedDeviceName'],['','__ALL__'],true) && !isset($known[$p['SelectedDeviceName']])) $issues[]='Check selected device after discovery.';
        foreach (json_decode($p['ManualEventDeviceMappings'],true) as $row)
            if (!isset($known[$row['MappedDeviceID']])) { $issues[]='Review device mappings after discovery.'; break; }
        if (!$this->routeAvailable($this->NormalizeHookName($p['HookName']))) $issues[]='Viewer hook already assigned or unavailable.';
        return $issues;
    }

    public function PreviewConfigurationImport(string $JSON): string
    {
        $p=$this->reviewedSettings($JSON);
        $old=$this->savedProperties();
        $changed=array_keys(array_filter($p,static fn($v,$k)=>($old[$k]??null)!==$v,ARRAY_FILTER_USE_BOTH));
        return json_encode(['changed'=>$changed,'review'=>$this->dependencyIssues($p),'disabled'=>true,
            'confirmation'=>self::fingerprint([$this->InstanceID,$old,$p])],self::JSON_FLAGS);
    }

    public function ImportConfiguration(string $JSON,string $Confirmation): void
    {
        if (!IPS_SemaphoreEnter('NestImport'.$this->InstanceID,1000)) throw new RuntimeException('Import busy.');
        try {
            $preview=json_decode($this->PreviewConfigurationImport($JSON),true,12,JSON_THROW_ON_ERROR);
            if (!hash_equals($preview['confirmation'],$Confirmation)) throw new RuntimeException('Preview again before applying.');
            $p=$this->reviewedSettings($JSON);
            $old=$this->savedProperties();
            try {
                foreach ($p as $key=>$value) IPS_SetProperty($this->InstanceID,$key,$value);
                IPS_ApplyChanges($this->InstanceID);
            } catch (Throwable $failure) {
                foreach ($p as $key=>$_) IPS_SetProperty($this->InstanceID,$key,$old[$key]);
                throw new RuntimeException('Import failed. Review the previous settings in the console.');
            }
        } finally { IPS_SemaphoreLeave('NestImport'.$this->InstanceID); }
    }

    public function CheckConfiguration(): string
    {
        $p=self::parseSettings($this->nativePayload($this->savedProperties()));
        return implode("\n",$this->dependencyIssues($p)) ?: 'Configuration structure and local links checked. Verify Google authorization separately.';
    }
}
