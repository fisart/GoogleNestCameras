<?php
declare(strict_types=1);
require __DIR__.'/../NestCameraViewer/Thermostat.php';
const ID='enterprises/example/devices/dining', P='sdm.devices.traits.';
function IPS_HasChanges($id){return false;}
function IPS_SemaphoreEnter($key,$ms){return true;}
function IPS_SemaphoreLeave($key){}
$count=0;
function checkClimate($condition,$label){
    if (!$condition) throw new RuntimeException($label);
    ++$GLOBALS['count'];
}
final class SimulatedNest {
    use NestThermostat;
    public $InstanceID=17,$age=5,$prefs=[],$sent=[],$reads=0,$code=200,$cache,$before,$after;
    public function __construct(string $mode='COOL',string $eco='OFF',string $fan='OFF'){
        $traits=[
            P.'Connectivity'=>['status'=>'ONLINE'],
            P.'ThermostatMode'=>['mode'=>$mode,'availableModes'=>['HEAT','COOL','HEATCOOL','OFF']],
            P.'ThermostatEco'=>['mode'=>$eco,'availableModes'=>['OFF','MANUAL_ECO']],
            P.'ThermostatTemperatureSetpoint'=>['coolCelsius'=>23.6,'heatCelsius'=>19],
            P.'Fan'=>['timerMode'=>$fan]
        ];
        $this->cache=$this->before=$this->after=['type'=>'sdm.devices.types.THERMOSTAT','raw'=>['name'=>ID,'traits'=>$traits]];
    }
    function ReadPropertyBoolean($name){return true;}
    function ReadPropertyInteger($name){return 600;}
    function ReadPropertyString($name){return json_encode($this->prefs);}
    function GetBuffer($name){return (string)(time()-$this->age);}
    function GetStatus(){return 102;}
    function GetCachedDevices(){return [ID=>$this->cache];}
    function FetchSingleDevice($id){return ++$this->reads===1?$this->before:$this->after;}
    function WriteAttributeString($key,$json){$this->cache=json_decode($json,true)[ID];}
    function UpdateSingleDeviceValues($id,$dev){}
    function GoogleRequest($url,$method,$body){
        $this->sent[]=[$url,$method,$body];
        return ['httpCode'=>$this->code];
    }
    function apply(array $form){
        return $this->applyThermostat($form+['key'=>hash('sha256',ID),'revision'=>$this->thermostatState($this->cache['raw']['traits'])['revision']])['result'];
    }
}
foreach ([
    ['COOL','OFF','OFF',['operation'=>'mode','value'=>'HEAT'],'ThermostatMode.SetMode',['mode'=>'HEAT']],
    ['HEAT','OFF','OFF',['operation'=>'target','heat'=>'20.5'],'ThermostatTemperatureSetpoint.SetHeat',['heatCelsius'=>20.5]],
    ['COOL','OFF','OFF',['operation'=>'target','cool'=>'24.1'],'ThermostatTemperatureSetpoint.SetCool',['coolCelsius'=>24.1]],
    ['HEATCOOL','OFF','OFF',['operation'=>'target','heat'=>'19.5','cool'=>'24.1'],'ThermostatTemperatureSetpoint.SetRange',['heatCelsius'=>19.5,'coolCelsius'=>24.1]],
    ['HEAT','OFF','OFF',['operation'=>'eco','value'=>'MANUAL_ECO'],'ThermostatEco.SetMode',['mode'=>'MANUAL_ECO']],
    ['HEAT','MANUAL_ECO','OFF',['operation'=>'eco','value'=>'OFF'],'ThermostatEco.SetMode',['mode'=>'OFF']],
    ['COOL','OFF','OFF',['operation'=>'fan','value'=>'30'],'Fan.SetTimer',['timerMode'=>'ON','duration'=>'1800s']],
    ['COOL','OFF','ON',['operation'=>'fan','value'=>'OFF'],'Fan.SetTimer',['timerMode'=>'OFF']]
] as [$mode,$eco,$fan,$form,$command,$params]){
    $sim=new SimulatedNest($mode,$eco,$fan);
    $trait=P.explode('.',$command)[0];
    $fields=$params;
    if(isset($params['duration'])){$fields=['timerMode'=>'ON','timerTimeout'=>gmdate('c',time()+1800)];}
    $sim->after['raw']['traits'][$trait]=array_replace($sim->after['raw']['traits'][$trait],$fields);
    checkClimate($sim->apply($form)==='confirmed',$command);
    checkClimate($sim->reads===2 && $sim->sent===[['https://smartdevicemanagement.googleapis.com/v1/'.ID.':executeCommand','POST',
        ['command'=>'sdm.devices.commands.'.$command,'params'=>$params]]],$command.' payload');
}
$target=['operation'=>'target','cool'=>'24'];
foreach (['offline','stale','hidden','wrong','changed','mode','eco','inverted','incomplete','missing','oversize','fan','bad','forged','unsupported','unchanged'] as $case){
    $sim=new SimulatedNest(in_array($case,['inverted','incomplete'])?'HEATCOOL':'COOL',$case==='eco'?'MANUAL_ECO':'OFF');
    $f=$target;
    switch ($case) {
        case 'offline': $sim->before['raw']['traits'][P.'Connectivity']['status']='OFFLINE';break;
        case 'stale': $sim->age=1500;break;
        case 'hidden': $sim->prefs=[['Device'=>ID,'Hidden'=>true]];break;
        case 'wrong': $sim->before['raw']['name']='other';break;
        case 'changed': $sim->before['raw']['traits'][P.'ThermostatMode']['mode']='HEAT';break;
        case 'mode': $f=['operation'=>'mode','value'=>'INVALID'];break;
        case 'inverted': $f['heat']='25';break;
        case 'missing': unset($sim->cache['raw']['traits'][P.'Connectivity']);break;
        case 'oversize': $f['cool']='999';break;
        case 'fan': $f=['operation'=>'fan','value'=>'600'];break;
        case 'bad': $f['cool']=['24'];break;
        case 'forged': $f['revision']='forged';break;
        case 'unsupported': $sim->cache['type']='sdm.devices.types.CAMERA';break;
        case 'unchanged': $f['cool']='23.6';break;
    }
    checkClimate(in_array($sim->apply($f),['changed','blocked'],true) && !$sim->sent,$case);
}
foreach ([200,403,0] as $code){
    $sim=new SimulatedNest();$sim->code=$code;
    checkClimate($sim->apply($target)===($code===403?'rejected':'unconfirmed') && count($sim->sent)===1,'no false confirmation or retry');
}
echo "Thermostat simulations: $count checks passed.\n";
