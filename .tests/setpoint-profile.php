<?php
declare(strict_types=1);

const VARIABLETYPE_INTEGER = 1, VARIABLETYPE_FLOAT = 2;

class IPSModuleStrict {}

function IPS_GetVariable(int $id): array
{
    return ['VariableType' => $GLOBALS['variables'][$id]];
}

function IPS_VariableProfileExists(string $name): bool
{
    return $name === 'Temperatur.Raum.2';
}

function IPS_SetVariableCustomProfile(int $id, string $name): void
{
    if ($name === 'Temperatur.Raum.2' && IPS_GetVariable($id)['VariableType'] !== VARIABLETYPE_FLOAT) {
        throw new RuntimeException('Profile type mismatch');
    }
    $GLOBALS['profiles'][$id] = $name;
}

require ($argv[1] ?? __DIR__.'/../NestCameraViewer/module.php');

$variables = [39187 => VARIABLETYPE_INTEGER, 39188 => VARIABLETYPE_FLOAT];
$profiles = [39187 => 'Existing.Integer', 39188 => ''];
$reflection = new ReflectionClass(NestCameraViewer::class);
$viewer = $reflection->newInstanceWithoutConstructor();
$apply = $reflection->getMethod('ApplyVariableProfile');
$setpoint = 'sdm.devices.traits.ThermostatTemperatureSetpoint';

foreach (['heatCelsius', 'coolCelsius'] as $field) {
    foreach (['float', 'integer'] as $incomingType) {
        $apply->invoke($viewer, 39187, $setpoint, $field, $incomingType);
        if ($profiles[39187] !== 'Existing.Integer') {
            throw new RuntimeException('Legacy integer profile changed');
        }

        $profiles[39188] = '';
        $apply->invoke($viewer, 39188, $setpoint, $field, $incomingType);
        if ($profiles[39188] !== 'Temperatur.Raum.2') {
            throw new RuntimeException('Float setpoint did not receive the float profile');
        }
    }
}

$apply->invoke($viewer, 39187, 'sdm.devices.traits.Humidity', 'ambientHumidityPercent', 'integer');
if ($profiles[39187] !== '~Humidity') {
    throw new RuntimeException('Humidity profile changed');
}

echo "Setpoint profiles: 9 checks passed.\n";
