<?php
declare(strict_types=1);

trait NestWebHooks
{
    public function SyncWebHooks(): void
    {
        $this->SetTimerInterval('HookTimer', 0);
        if (IPS_GetKernelRunlevel() !== KR_READY || IPS_HasChanges($this->InstanceID)) {
            $this->SetTimerInterval('HookTimer', 1000);
            return;
        }
        try {
            $names = [];
            if ($this->ReadPropertyBoolean('Enabled')) {
                $event = $this->GetBuffer('RegisteredEventHookName');
                if ($event === '' || $this->GetBuffer('StartupPending') !== '') return;
                $names[] = $event;
                if ($this->ReadPropertyBoolean('WebEnabled')) {
                    $names[] = $this->dashboardHook();
                    $names[] = $this->ReadAttributeString('RegisteredHookName');
                    $names = array_merge($names, json_decode($this->ReadAttributeString('RegisteredCameraHooksJson'), true, 8, JSON_THROW_ON_ERROR));
                }
            }
            if (count($names) !== count(array_unique($names))) throw new RuntimeException('Duplicate Nest path.');
            $this->reconcileHooks(array_map(static fn(string $name) => '/hook/'.$name, $names));
        } catch (Throwable $e) {
            $this->LogMessage('Nest registration failed. Check WebHook Control for conflicting paths or pending changes.', KL_MESSAGE);
            $this->SetValue('StreamStatus', 'WebHook Control registration failed');
            $this->SetStatus(self::STATUS_GOOGLE_ERROR);
        }
    }

    private function reconcileHooks(array $paths): void
    {
        if (!IPS_SemaphoreEnter('ALPORT.WebhookControl', 1000)) {
            $this->SetTimerInterval('HookTimer', 1000);
            return;
        }
        try {
            $ids = IPS_GetInstanceListByModuleID('{015A6EB8-D6E5-4B93-B496-0D3F77AE9FE1}');
            if (count($ids) !== 1) throw new RuntimeException('WebHook Control unavailable.');
            $control = (int)$ids[0];
            if (IPS_HasChanges($control)) {
                $this->SetTimerInterval('HookTimer', 1000);
                return;
            }
            $raw = IPS_GetProperty($control, 'Hooks');
            $hooks = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
            $old = json_decode($this->ReadAttributeString('ManagedHookPaths') ?: '[]', true, 8, JSON_THROW_ON_ERROR);
            if (!is_array($hooks) || !array_is_list($hooks) || !is_array($old) || !array_is_list($old))
                throw new RuntimeException('Invalid hook list.');
            $next = [];
            $pending = array_fill_keys($paths, true);
            foreach ($hooks as $row) {
                $path = $row['Hook'] ?? null;
                if (!is_string($path) || !isset($row['TargetID'])) throw new RuntimeException('Invalid hook row.');
                $mine = (int)$row['TargetID'] === $this->InstanceID;
                if (in_array($path, $paths, true)) {
                    if (!$mine || !isset($pending[$path])) throw new RuntimeException('Hook already assigned.');
                    unset($pending[$path]);
                } elseif ($mine && in_array($path, $old, true)) continue;
                $next[] = $row;
            }
            foreach (array_keys($pending) as $path) {
                if (!preg_match('~^/hook/[a-z0-9_-]+$~D', $path)) throw new RuntimeException('Invalid Nest path.');
                $next[] = ['Hook'=>$path, 'TargetID'=>$this->InstanceID];
            }
            // Upgrade only internal entries that WebHook Control identifies as this instance's.
            if (!$old || $pending) {
                $form = json_decode(IPS_GetConfigurationForm($control), true, 32, JSON_THROW_ON_ERROR);
                $release = [];
                foreach ($form['actions'] ?? [] as $field) {
                    if (($field['name'] ?? '') !== 'InternalHooks') continue;
                    foreach ($field['values'] ?? [] as $row) {
                        $name = preg_replace('~^/hook/~', '', (string)$row['Hook']);
                        if ((int)$row['TargetID'] === $this->InstanceID) $release[] = $name;
                        elseif (in_array('/hook/'.$name, $paths, true)) throw new RuntimeException('Internal path conflict.');
                    }
                }
                foreach ($release as $name) {
                    if (!$this->UnregisterHook($name)) throw new RuntimeException('Internal hook removal failed.');
                }
            }
            if ($next !== $hooks) {
                if (IPS_HasChanges($control) || IPS_GetProperty($control, 'Hooks') !== $raw) {
                    $this->SetTimerInterval('HookTimer', 1000);
                    return;
                }
                IPS_SetProperty($control, 'Hooks', json_encode($next, JSON_THROW_ON_ERROR));
                IPS_ApplyChanges($control);
                if (IPS_HasChanges($control) || json_decode(IPS_GetProperty($control, 'Hooks'), true) != $next)
                    throw new RuntimeException('Hook readback failed.');
            }
            $this->WriteAttributeString('ManagedHookPaths', json_encode($paths, JSON_THROW_ON_ERROR));
        } finally {
            IPS_SemaphoreLeave('ALPORT.WebhookControl');
        }
    }
}
