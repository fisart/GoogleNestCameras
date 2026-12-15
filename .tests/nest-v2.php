<?php
declare(strict_types=1);
ob_start();
const KL_MESSAGE=2, IPS_KERNELMESSAGE=10100;
$checks=0; $allowed=false; $calls=0;
function verify($condition,$name){global $checks;if(!$condition)throw new RuntimeException($name);++$checks;}
function IPS_GetConfiguration($id){return json_encode($GLOBALS['v']->props,JSON_THROW_ON_ERROR);}
function IPS_HasChanges($id){return false;}
function IPS_InstanceExists($id){return $id===12;}
function IPS_GetInstance($id){return ['InstanceStatus'=>102,'ModuleInfo'=>['ModuleID'=>'{52165EDD-B2C0-40EC-8A59-42A97319B6E2}']];}
function IPS_GetProperty($id,$key){return $key==='Hooks'?'[]':true;}
function IPS_GetInstanceListByModuleID($id){return $id==='{015A6EB8-D6E5-4B93-B496-0D3F77AE9FE1}'?[101]:[];}
function IPS_VariableExists($id){return false;}
function IPS_SemaphoreEnter($k,$ms){return true;}
function IPS_SemaphoreLeave($k){}
function IPS_SetProperty($id,$name,$value){$GLOBALS['v']->props[$name]=$value;}
function IPS_ApplyChanges($id){verify(!$GLOBALS['v']->props['Enabled'],'unsafe import');}
function SECB_IsNativePortalAuthenticatedWithContext($id,$context){
    ++$GLOBALS['calls'];$ctx=json_decode($context,true);
    verify(!isset($ctx['HTTP_AUTHORIZATION']) && isset($ctx['HTTP_HOST']),'context');
    return $GLOBALS['allowed'];
}
function SECB_GetNativePortalLoginURL($id,$path,$context){return '/hook/login';}
function GetValue($id){return '';}
function IPS_GetLibrary($id){return ['Version'=>'2.0.0','Build'=>6];}
class IPSModuleStrict {
    public int $InstanceID=17;
    public array $props=[],$buf=['CsrfKey'=>'fixture'],$attrs=[];
    public function Create(){}
    public function GetStatus(){return 102;}
    public function GetBuffer($key){return $this->buf[$key]??'';}
    public function GetIDForIdent($id){return 1;}
    public function ReadAttributeString($key){return $this->attrs[$key]??'';}
    public function __call($fn,$args) {
        if(str_starts_with($fn,'RegisterProperty'))$this->props[$args[0]]=$args[1];
        elseif(str_starts_with($fn,'ReadProperty'))return $this->props[$args[0]];
        elseif(!str_starts_with($fn,'Register'))throw new RuntimeException($fn);
    }
}
require __DIR__.'/../NestCameraViewer/module.php';
$v=new NestCameraViewer(); $v->Create();
$v->props['VaultInstanceID']=12;
$v->props['OAuthSetupClientSecret']='DO_NOT_EXPORT';
$v->props['BootstrapAuthorizationCode']='DO_NOT_EXPORT';
$v->props['OAuthSetupConnectionName']='café/庭';
$v->props['AuthMode']=0;
$initial=serialize($v);
$export=$v->ExportConfigurationBackup();
$envelope=json_decode($export,true);
verify(!str_contains($export,'DO_NOT_EXPORT'),'credential leak');
verify($envelope['payload']===json_decode($v->ExportConfiguration(),true),'native parity');
verify(json_decode($v->ValidateConfigurationBackup($v->ExportConfiguration()),true)['valid'],'reject own export');
foreach(['missing','unknown','type','mapping','format','reference'] as $case){
    $bad=$envelope['payload'];
    switch($case){
        case 'missing':unset($bad['settings']['Enabled']);break;
        case 'unknown':$bad['settings']['OAuthSetupClientSecret']='leak';break;
        case 'type':$bad['settings']['WebEnabled']='true';break;
        case 'mapping':$bad['settings']['ManualEventDeviceMappings']='[{}]';break;
        case 'format':$bad['format']='future';break;
        case 'reference':$bad['settings']['GlobalClientRecord']='__LOCAL__/bad';break;
    }
    verify(!json_decode($v->ValidateConfigurationBackup(json_encode($bad)),true)['valid'],$case);
}
verify($initial===serialize($v),'write during validation');
$devices=['thermostat'=>['type'=>'sdm.devices.types.THERMOSTAT','label'=>'Dining room'],
    'pool'=>['type'=>'sdm.devices.types.CAMERA','label'=>'Pool'],
    'screen'=>['type'=>'sdm.devices.types.DISPLAY','label'=>'Screen']];
$v->attrs['CachedDevicesJson']=json_encode($devices);
function invokeNest($name,...$args){return (new ReflectionMethod($GLOBALS['v'],$name))->invoke($GLOBALS['v'],...$args);}
verify(invokeNest('ResolveSelectedDeviceName',$devices)==='pool','thermostat fallback');
verify(invokeNest('ResolveSelectedDeviceName',array_slice($devices,0,1))==='','empty camera list');
function requestNest($path,$action,$method='GET',$token=''){
    global $calls;
    $_SERVER=['REQUEST_URI'=>'/hook/'.$path,'REQUEST_METHOD'=>$method,'HTTP_HOST'=>'example.test','HTTP_ORIGIN'=>'https://example.test',
        'HTTP_COOKIE'=>'session=example','HTTP_X_NEST_CSRF'=>$token,'HTTP_AUTHORIZATION'=>'ignored'];
    $_GET=['action'=>$action];$_POST=[];http_response_code(200);
    ob_start();invokeNest('ProcessHookData');return [http_response_code(),ob_get_clean()];
}
foreach(['nestcam','google_nest_17'] as $path)foreach(['page','devices','state','info','generate','extend','stop','export','preview','import','ping','authcheck'] as $action){
    [$status,$body]=requestNest($path,$action);
    verify($status===($action==='page'?303:401) && !str_contains($body,'Pool'),'unauthorized '.$action);
}
$allowed=true;
verify(requestNest('nestcam','generate','POST')[0]===403,'CSRF missing');
verify(requestNest('nestcam','stop')[0]===405,'GET mutation');
[$status,$body]=requestNest('google_nest_17','state');
verify($status===200 && count(json_decode($body,true)['rows'])===3,'dashboard state');
$token=json_decode($body,true)['csrf'];
verify(requestNest('google_nest_17','thermostat')[0]===405,'GET thermostat command');
verify(requestNest('google_nest_17','thermostat','POST','wrong')[0]===403,'thermostat CSRF');
verify(json_decode(requestNest('google_nest_17','thermostat','POST',$token)[1],true)['result']==='blocked','empty thermostat command');
verify(requestNest('google_nest_17','preview','POST','wrong')[0]===403,'forged token');
verify(requestNest('nestcam','page')[0]===200,'viewer html');
verify(requestNest('google_nest_17','page')[0]===200,'dashboard html');
$allowed=false;
verify(requestNest('google_nest_17','thermostat','POST',$token)[0]===401,'thermostat session expired');
verify(requestNest('google_nest_17','import','POST',$token)[0]===401,'revoked');
$json=$v->ExportConfiguration();
$preview=json_decode($v->PreviewConfigurationImport($json),true);
$v->props['Debug']=true;
try{$v->ImportConfiguration($json,$preview['confirmation']);throw new Exception('stale preview');}
catch(RuntimeException $e){verify(str_contains($e->getMessage(),'Preview again'),'stale preview rejected');}
$v->ImportConfiguration($json,json_decode($v->PreviewConfigurationImport($json),true)['confirmation']);
verify(!$v->props['Enabled'] && !$v->props['WebEnabled'] && $v->props['AuthMode']===2 && !$v->props['BootstrapAuthorizationCode'],'safe restore');
ob_end_clean();
echo "Nest v2 configuration, session and restore: $checks checks passed.\n";
