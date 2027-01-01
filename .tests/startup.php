<?php
declare(strict_types=1);

// Run with php -n .tests/startup.php. No Symcon runtime, network or real credentials.
const IPS_KERNELMESSAGE = 100, KR_READY = 10103, IS_STANDBY = 106, KL_ERROR = 1, KL_MESSAGE = 2;
const CURLOPT_RETURNTRANSFER = 1, CURLOPT_HTTPHEADER = 2, CURLOPT_TIMEOUT = 3,
    CURLOPT_SSL_VERIFYPEER = 4, CURLOPT_SSL_VERIFYHOST = 5, CURLOPT_CUSTOMREQUEST = 6,
    CURLINFO_HTTP_CODE = 7, CURLOPT_POST = 8, CURLOPT_POSTFIELDS = 9;
if (extension_loaded('curl') || function_exists('IPS_GetKernelVersion')) {
    exit("Use isolated PHP CLI without curl or Symcon.\n");
}
function check(bool $ok, string $why): void {
    if (!$ok) throw new RuntimeException($why);
    ++$GLOBALS['checks'];
}
$registry=[];$internal=[];$writes=0;$locked=false;$dirty=false;
function IPS_HasChanges($id){return $id===10 && $GLOBALS['dirty'];}
function IPS_SemaphoreEnter($name,$ms){return !$GLOBALS['locked'];}
function IPS_SemaphoreLeave($name){}
function IPS_GetConfigurationForm($id){return json_encode(['actions'=>[['name'=>'InternalHooks','values'=>$GLOBALS['internal']]]]);}
function IPS_SetProperty($id,$key,$value){
    check($id===10 && $key==='Hooks' && !$GLOBALS['dirty'],'unexpected registry write');
    $GLOBALS['registry']=json_decode($value,true,32,JSON_THROW_ON_ERROR);
}
function IPS_ApplyChanges($id){check($id===10,'wrong control');++$GLOBALS['writes'];}
function IPS_LogMessage($sender, $message){$GLOBALS['cleanupMessage'] = $message;}
function ownedHooks($id){return array_values(array_map(fn($r)=>substr($r['Hook'],6),array_filter($GLOBALS['registry'],fn($r)=>$r['TargetID']===$id)));}
function IPS_GetInstanceListByModuleID($module){return [10];}
function IPS_GetKernelRunlevel() { return $GLOBALS['level']; }
function IPS_InstanceExists($id) { return in_array($id, [10, 11, ...($GLOBALS['existingViewers'] ?? [])], true); }
function IPS_GetInstance($id) {
    $type = $id === 10 ? '{7C5A3841-3F7B-4D2A-9E1C-5B6D8F9A0E12}' : '{52165EDD-B2C0-40EC-8A59-42A97319B6E2}';
    return ['InstanceStatus' => $GLOBALS['status'][$id], 'ModuleInfo' => ['ModuleID' => $GLOBALS['types'][$id] ?? $type]];
}
function IPS_GetProperty($id, $name) {
    if ($name==='Hooks') return json_encode($GLOBALS['registry']);
    check($id === 10 && $name === 'NativeBackendInstanceID', 'unexpected property');
    return $GLOBALS['backend'];
}
function SEC_GetSecret($id, $scope) {
    check($id === 10 && $scope === '__LOCAL__', 'unexpected vault');
    if ($GLOBALS['record'] === null) throw new Exception('Interface unavailable');
    return $GLOBALS['record'];
}
function IPS_ScriptExists($id) { return $id === 45; }
function IPS_SetScriptContent(...$args) { ++$GLOBALS['setup']; }
function IPS_VariableExists($id) { return $id > 0; }
function IPS_GetObjectIDByIdent($ident, $parent) { return 90; }
function IPS_GetChildrenIDs($id) { return []; }
function IPS_SetName(...$args) {}
function IPS_SetVariableCustomAction(...$args) {}
function IPS_SetVariableCustomProfile(...$args) {}
function GetValue($id) { return $id === 33 ? $GLOBALS['expiry'] : 'fixture'; }
function SetValue($id, $v) {}
function curl_init($url) { return $url; }
function curl_setopt_array($url, $options) {
    if ($url === 'https://oauth2.googleapis.com/token') {
        check($options[CURLOPT_POST] && str_contains($options[CURLOPT_POSTFIELDS], 'grant_type=refresh_token'), 'unexpected grant');
        return;
    }
    check(($options[CURLOPT_CUSTOMREQUEST] ?? '') === 'GET' && str_ends_with($url, '/devices'), 'unexpected outbound action');
}
function curl_exec($url) {
    if ($url === 'https://oauth2.googleapis.com/token') {
        ++$GLOBALS['renewals'];
        return $GLOBALS['http'] === 200 ? '{"access_token":"fixture","expires_in":3600}' : '{"error":"invalid_grant"}';
    }
    ++$GLOBALS['requests'];
    return '{"devices":[{"name":"enterprises/example/devices/lab","type":"sdm.devices.types.CAMERA","traits":{}}]}';
}
function curl_getinfo(...$args) { return $GLOBALS['http']; }
function curl_close($ch) {}
function curl_error($ch) { return ''; }

class IPSModuleStrict {
    public int $InstanceID = 7, $status = 0;
    public bool $interfaceAvailable = true;
    public bool $destroyed = false;
    public array $buffers = [], $timers = [], $values = [], $attributes = [], $messages = [];
    public array $properties = ['Enabled'=>true,'WebEnabled'=>false,'VaultInstanceID'=>10, 'AutoRefreshSeconds'=>30, 'ExternalAccessTokenVariableID'=>30,
        'ExternalRefreshTokenVariableID'=>31, 'OAuthConnectionIdent'=>'fake/record'];
    public function Create(): void {}
    public function ApplyChanges(): void {}
    public function RegisterMessage($id,$message) { $this->messages[] = [$id,$message]; }
    public function RegisterTimer($name,$ms,$script) {
        if ($name === 'StartupTimer') check(str_contains($script, 'NESTCAM_RetryStartup(') && $ms === 0, 'startup entry');
        $this->timers[$name] = $ms;
    }
    public function SetTimerInterval($name,$ms) {
        if (!$this->interfaceAvailable) throw new RuntimeException('InstanceInterface is not available');
        check(isset($this->timers[$name]), 'unregistered timer');
        $this->timers[$name] = $ms;
    }
    public function GetBuffer($key) { return $this->buffers[$key] ?? ''; }
    public function SetBuffer($key,$v) {
        if (!$this->interfaceAvailable) throw new RuntimeException('InstanceInterface is not available');
        $this->buffers[$key] = $v;
    }
    public function GetStatus() { return $this->status; }
    public function SetStatus($s) { check(in_array($s, [102, 104, IS_STANDBY], true) || $s >= 200, "unsupported instance status"); $this->status = $s; }
    public function SetValue($key,$v) {
        $this->values[$key] = $v;
        if ($key === 'AccessTokenExpiresAt') $GLOBALS['expiry'] = $v;
    }
    public function ReadPropertyInteger($key) { return $this->properties[$key] ?? 0; }
    public function ReadPropertyBoolean($key) { return $this->properties[$key] ?? false; }
    public function ReadPropertyString($key) { return $this->properties[$key] ?? ''; }
    public function ReadAttributeInteger($key) { return 45; }
    public function ReadAttributeString($key) {
        if (!$this->interfaceAvailable) throw new RuntimeException('InstanceInterface is not available');
        return $this->attributes[$key] ?? '';
    }
    public function WriteAttributeString($key,$v) { $this->attributes[$key] = $v; }
    public function GetIDForIdent($key) { return $key === 'AccessTokenExpiresAt' ? 33 : 32; }
    public function RegisterAttributeBoolean($key,$default) { $this->attributes[$key] ??= $default; }
    public function ReadAttributeBoolean($key) { return $this->attributes[$key]; }
    public function WriteAttributeBoolean($key,$v) { $this->attributes[$key] = $v; }
    public function UnregisterHook($hook) {
        foreach ($GLOBALS['internal'] as $key=>$row) {
            if ($row['Hook']===$hook && $row['TargetID']===$this->InstanceID) {
                unset($GLOBALS['internal'][$key]);return true;
            }
        }
        throw new RuntimeException('Unexpected internal hook removal');
    }
    public function Destroy(): void { $this->destroyed = true; }
    public function LogMessage(...$args) {}
    public function __call($name,$args) {
        if (!preg_match('/^Register(Property|Attribute|Variable)/', $name)) throw new Exception($name);
    }
}
require __DIR__ . '/../NestCameraViewer/module.php';
$checks = 0;
$valid = '{"fake":{"record":{"EnterpriseID":"lab","ClientID":"fake","ClientSecret":"fixture"}}}';
function viewer(): NestCameraViewer {
    global $level, $status, $record, $valid, $http, $requests, $setup, $backend, $renewals, $expiry;
    $level = KR_READY;
    $GLOBALS['types'] = [];
    $status = [10=>102,11=>102];
    $backend = 11;
    $record = $valid;
    $http = 200;
    $requests = $setup = $renewals = 0;
    $expiry = '2099-01-01';
    $v = new NestCameraViewer();
    $v->Create();
    check(in_array([0,IPS_KERNELMESSAGE], $v->messages, true), 'kernel subscription');
    return $v;
}
function pending($v): void {
    global $requests, $setup;
    check($v->timers['StartupTimer'] === 1000 && $v->timers['RefreshTimer'] === 0, 'waiting timers');
    check(!$requests && !$setup && !$GLOBALS['renewals'], 'side effect while waiting');
}
function completed($v): void {
    global $requests, $setup;
    $v->MessageSink(0, 0, IPS_KERNELMESSAGE, [KR_READY]);
    $v->RetryStartup();
    check($v->timers['StartupTimer'] === 0 && $v->timers['RefreshTimer'] === 30000, 'ready timers');
    check($v->status === 102 && $requests === 1 && $setup === 1, 'setup and discovery exactly once');
}
$v = viewer();
$level = 10101;
$v->ApplyChanges();
$level = KR_READY;
$v->RetryStartup();
completed($v);
$v = viewer();
$backend = false;
$v->ApplyChanges();
pending($v);
$backend = 11;
$v->RetryStartup();
completed($v);
foreach ([10, 11] as $wrong) {
    $v = viewer();
    $types[$wrong] = '{UNRELATED}';
    $v->ApplyChanges();
    check($v->status === 200 && !$v->timers['StartupTimer'] && !$requests && !$setup, 'wrong module rejected');
}
$v = viewer();
$level = 10101;
$v->ApplyChanges();
$v->MessageSink(0, 0, IPS_KERNELMESSAGE, [KR_READY]);
$v->RetryStartup();
pending($v);
$level = KR_READY;
$status[10] = 200;
$v->RetryStartup();
pending($v);
$status = [10=>102,11=>101];
$v->RetryStartup();
pending($v);
$status[11] = 102;
$record = null;
$v->RetryStartup();
pending($v);
$record = '';
$v->RetryStartup();
pending($v);
$record = $valid;
$v->RetryStartup();
completed($v);

$v = viewer();
$v->properties['IsTokenMaster'] = true;
$level = 10101;
$v->ApplyChanges();
$level = KR_READY;
$v->MessageSink(0, 0, IPS_KERNELMESSAGE, [KR_READY]);
completed($v);
$v = viewer();
$backend = 0;
$v->ApplyChanges();
completed($v);
$v = viewer();
$status[10] = 200;
$v->ApplyChanges();
for ($i = 0; $i < 60; ++$i) $v->RetryStartup();
check($v->status === 200 && !$v->timers['StartupTimer'] && !$requests && !$setup, 'bounded wait');
foreach (['{}', 'bad json', '{"fake":{"record":{}}}'] as $invalid) {
    $v = viewer();
    $record = $invalid;
    $v->ApplyChanges();
    check($v->status === 200 && !$v->timers['StartupTimer'] && !$requests && !$setup, 'permanent local failure');
}
$v = viewer();
$http = 401;
$v->ApplyChanges();
$v->RetryStartup();
check($v->status === 202 && $requests === 1 && !$v->timers['StartupTimer'] && !$v->timers['RefreshTimer'], 'no Google retry');
$v = viewer();
$v->properties['IsTokenMaster'] = true;
$expiry = '';
$http = 400;
$v->ApplyChanges();
$v->RetryStartup();
$v->MessageSink(0, 0, IPS_KERNELMESSAGE, [KR_READY]);
check($renewals === 1 && !$requests && $v->status === 202 && !$v->timers['StartupTimer'] && !$v->timers['RefreshTimer'], 'invalid_grant stops');
$v = viewer();
$v->properties['IsTokenMaster'] = true;
$expiry = '';
$status[11] = 101;
$v->ApplyChanges();
pending($v);
$status[11] = 102;
$v->RetryStartup();
completed($v);
check($renewals === 1 && strtotime($expiry) > time(), 'master renews once after readiness');
$expiry = '';
$v->AutoRefresh();
check($requests === 2 && $renewals === 2 && strtotime($expiry) > time(), 'normal automatic renewal');
$v = viewer();
$v->properties['AutoRefreshSeconds'] = 0;
$v->ApplyChanges();
check($v->status === 102 && !$v->timers['RefreshTimer'] && !$renewals, 'mirror honours disabled auto-refresh');
// Unsigned events are rejected (403). Unowned paths return 404.
function checkEventRoute(NestCameraViewer $viewer, string $hook, bool $owned): void {
    $_SERVER['REQUEST_URI'] = '/hook/' . $hook . '?fixture=1';
    http_response_code(200);
    ob_start();
    (new ReflectionMethod($viewer, 'ProcessHookData'))->invoke($viewer);
    $body = ob_get_clean();
    $expectedBody = !$owned && $viewer->properties['Enabled'] && $viewer->properties['WebEnabled'] ? 'Not found' : '';
    check(http_response_code() === ($owned ? 403 : 404) && $body === $expectedBody,
        'event routing for ' . $viewer->InstanceID . ' at ' . $hook);
}
$beforeHooks = $checks;
$legacy = 'webhook_for_google_events';
$old = viewer();
$old->properties['WebEnabled']=true;
$registry=[['Hook'=>'/hook/portal','TargetID'=>999],['Hook'=>'/hook/custom','TargetID'=>7]];
$original=$registry;
$internal=[['Hook'=>'other','TargetID'=>92],['Hook'=>'pool','TargetID'=>7],['Hook'=>$legacy,'TargetID'=>7],['Hook'=>'google_nest_7','TargetID'=>7]];
$old->properties['HookName'] = $old->attributes['RegisteredHookName'] = 'pool';
$old->ApplyChanges();
check(!$writes && $old->timers['HookTimer']>0,'No cross-module write in apply');
$dirty=true;$old->SyncWebHooks();check(!$writes && $old->timers['HookTimer']===1000,'Preserve pending changes');
$dirty=false;$locked=true;$old->SyncWebHooks();check(!$writes && $internal[1]['Hook']==='pool','Do not race Portal');
$locked=false;$old->SyncWebHooks();
check(ownedHooks(7)===['custom',$legacy,'google_nest_7','pool'] && $writes===1,'Migration keeps URLs');
check($internal===[['Hook'=>'other','TargetID'=>92]],'Only migrate own internal hooks');
$old->SyncWebHooks();check($writes===1,'Stable registration');
$cameraMap=['a'=>['label'=>'Side gate','type'=>'sdm.devices.types.CAMERA'],'b'=>['label'=>'Portal','type'=>'sdm.devices.types.CAMERA']];
(new ReflectionMethod($old,'RegisterGeneratedCameraHooks'))->invoke($old,$cameraMap);
$old->SyncWebHooks();
check(ownedHooks(7)===['custom',$legacy,'google_nest_7','pool','side_gate'],'Add available generated routes only');
$old->ApplyChanges();$old->SyncWebHooks();
check(!in_array('side_gate',ownedHooks(7),true),'Drop obsolete camera links');
checkEventRoute($old, $legacy, true);

foreach ([41 => 42, 42 => 41] as $id => $otherID) {
    $new = viewer();
    $new->InstanceID = $id;
    $new->properties['WebEnabled']=true;
    $new->properties['HookName'] = 'viewer_' . $id;
    $route = $legacy . '_' . $id;
    $level = 10101;
    $new->ApplyChanges();
    check(!ownedHooks($id), 'no hooks before kernel readiness');
    $level = KR_READY;
    $new->RetryStartup();
    $new->SyncWebHooks();
    check(ownedHooks($id) === [$route,'google_nest_'.$id, 'viewer_' . $id], 'distinct new event hook');
    checkEventRoute($new, $route, true);
    checkEventRoute($new, $legacy, false);
    checkEventRoute($new, $legacy . '_' . $otherID, false);
    checkEventRoute($old, $route, false);
    $new->properties['HookName'] = 'renamed_' . $id;
    $new->ApplyChanges();
    $new->SyncWebHooks();
    check(ownedHooks($id) === [$route,'google_nest_'.$id, 'renamed_' . $id], 'viewer rename preserves event URL');
    $new->buffers = [];
    $new->Create();
    $new->ApplyChanges();
    $new->SyncWebHooks();
    check(ownedHooks($id) === [$route,'google_nest_'.$id, 'renamed_' . $id], 'restart retains per-instance routing');
    $new->properties['WebEnabled']=false;$new->ApplyChanges();$new->SyncWebHooks();
    check(ownedHooks($id)===[$route],'Disable HTML only');
    $new->properties['Enabled']=false;$new->ApplyChanges();$new->SyncWebHooks();
    check(!ownedHooks($id),'Disable all routes');
    $new->Destroy();
    check(!ownedHooks($id), 'remove only the current viewer hooks');
    checkEventRoute($new, $route, false);
    checkEventRoute($old, $legacy, true);
}
$failed = viewer();
$failed->InstanceID=66;
$failed->properties['WebEnabled']=true;
$failed->properties['HookName']='portal';
$before=$registry;
$failed->ApplyChanges();
$failed->SyncWebHooks();
check($registry===$before && $failed->status===202,'No partial registration on conflicting owner');
$failed->Destroy();
check($registry===$before,'Never remove a rejected hook');
$internal[]=['Hook'=>'viewer_66','TargetID'=>999];
$failed->properties['HookName']='viewer_66';$failed->ApplyChanges();$failed->SyncWebHooks();
check($registry===$before && $failed->status===202 && count($internal)===2,'Internal collision is preserved');
$old->Destroy();
$otherTargets = [$original[0]];
check($registry===$otherTargets,'Remove routes to deleted target and preserve other targets');

$unloading = viewer();
$unloading->InstanceID = 67;
$fixtureHook = ['Hook'=>'/hook/destroy_fixture', 'TargetID'=>67];
$registry[] = $fixtureHook;
$before = $registry;
$existingViewers = [67];
$unloading->interfaceAvailable = false;
$unloading->Destroy();
check($unloading->destroyed && $registry === $before, 'Update delegates teardown and retains routes without the interface');

$deleting = viewer();
$deleting->InstanceID = 67;
$existingViewers = [];
$deleting->interfaceAvailable = false;
$dirty = true;
$deleting->Destroy();
check($deleting->destroyed && $registry === $before && isset($cleanupMessage), 'Pending registry edits are preserved and reported');
$dirty = false;
$deleting->Destroy();
check($deleting->destroyed && $registry === $otherTargets, 'Deletion removes only the deleted target without the interface');

echo "Startup regression: $beforeHooks checks passed.\n";
echo "Event hook regression: " . ($checks - $beforeHooks) . " checks passed.\n";
