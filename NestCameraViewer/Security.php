<?php
declare(strict_types=1);

trait NestSecurity
{
    private const BACKEND='{52165EDD-B2C0-40EC-8A59-42A97319B6E2}';
    private const ADAPTER='{7C5A3841-3F7B-4D2A-9E1C-5B6D8F9A0E12}';

    private function nativeBackend(): int
    {
        $id=$this->ReadPropertyInteger('VaultInstanceID');
        if (!$id || !IPS_InstanceExists($id) || IPS_HasChanges($id)) throw new RuntimeException('Verify Secrets selection.');
        if (strtoupper(IPS_GetInstance($id)['ModuleInfo']['ModuleID'])===self::ADAPTER) {
            $a=json_decode(SEC_GetReplacementInfo($id),true,32,JSON_THROW_ON_ERROR);
            if (($a['engine']??'')!=='native-only' || ($a['ready']??false)!==true) throw new RuntimeException('Native adapter required.');
            $id=(int)$a['backend'];
        }
        if (!$id || !IPS_InstanceExists($id) || IPS_HasChanges($id) || strtoupper(IPS_GetInstance($id)['ModuleInfo']['ModuleID'])!==self::BACKEND
            || IPS_GetInstance($id)['InstanceStatus']!==102 || IPS_GetProperty($id,'Enabled')!==true)
            throw new RuntimeException('Native Secrets unavailable.');
        return $id;
    }

    private function requestContext(): string
    {
        $context=array_intersect_key($_SERVER,array_flip(['HTTP_HOST','HTTP_COOKIE','REMOTE_ADDR','HTTPS','REQUEST_SCHEME',
            'HTTP_X_FORWARDED_HOST','HTTP_X_FORWARDED_PROTO','HTTP_FORWARDED']));
        foreach ($context as $key=>$v) if (!is_string($v) || strlen($v)>($key==='HTTP_COOKIE'?16384:1024) || preg_match('/[\x00-\x1f\x7f]/',$v))
            throw new RuntimeException('Invalid request.');
        return json_encode($context,JSON_THROW_ON_ERROR);
    }

    private function csrf(int $slot): string
    {
        $cookie=$_SERVER['HTTP_COOKIE']??'';
        if ($cookie==='') throw new RuntimeException('No session cookie.');
        $key=$this->GetBuffer('CsrfKey');
        if ($key==='') throw new RuntimeException('Apply the instance before accessing the page.');
        return hash_hmac('sha256',$this->InstanceID.':'.$slot.':'.($_SERVER['HTTP_HOST']??'').':'.$cookie,$key);
    }

    private function browserAccess(string $action,string $path): bool
    {
        header('Cache-Control: private, no-store');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');
        header('X-Frame-Options: SAMEORIGIN');
        try {
            if (!$this->IsWebhookAuthenticated()) {
                if ($action==='page') {
                    $url=$this->GetWebhookLoginUrl();
                    if ($url==='' || preg_match('/[\r\n]/',$url)) throw new RuntimeException();
                    header('Location: '.$url,true,303);
                } else $this->SendJson(['ok'=>false,'error'=>'Sign in again.'],401);
                return false;
            }
            $write=in_array($action,['generate','extend','stop','preview','import','clearLog','thermostat'],true);
            if (($_SERVER['REQUEST_METHOD']??'')!==($write?'POST':'GET')) { http_response_code(405); return false; }
            if ($write) {
                $origin=strtolower($_SERVER['HTTP_ORIGIN']??'');
                $expected='https://'.strtolower($_SERVER['HTTP_HOST']??'');
                $token=$_SERVER['HTTP_X_NEST_CSRF']??'';
                $slot=intdiv(time(),1800);
                if ($origin!==$expected || (!hash_equals($this->csrf($slot),$token) && !hash_equals($this->csrf($slot-1),$token))) {
                    $this->SendJson(['ok'=>false,'error'=>'Reload the protected page.'],403); return false;
                }
            }
            if ($action==='page') {
                $this->nonce=base64_encode(random_bytes(24));
                header("Content-Security-Policy: default-src 'none'; script-src 'nonce-".$this->nonce."'; style-src 'unsafe-inline'; connect-src 'self'; media-src 'self' blob:; img-src 'self' data:; frame-ancestors 'self'; base-uri 'none'; form-action 'self'");
            }
            return true;
        } catch (Throwable $e) {
            http_response_code(503); echo 'Native session service unavailable.'; return false;
        }
    }

    private string $nonce='';

    private function routeAvailable(string $name): bool
    {
        $ids=IPS_GetInstanceListByModuleID('{015A6EB8-D6E5-4B93-B496-0D3F77AE9FE1}');
        if (count($ids)!==1) return false;
        $hooks=json_decode(IPS_GetProperty($ids[0],'Hooks'),true,32,JSON_THROW_ON_ERROR);
        if (!is_array($hooks)) return false;
        foreach ($hooks as $hook) if (($hook['Hook']??'')==='/hook/'.$name && (int)$hook['TargetID']!==$this->InstanceID) return false;
        return true;
    }

    private function tokenRecord(): string
    {
        return 'NestGrants/Viewer'.$this->InstanceID;
    }

    private function readGrant(): array
    {
        $rows=SECB_GetExplorerFields($this->nativeBackend(),'__LOCAL__/'.$this->tokenRecord());
        $grant=array_column($rows,'Value','Key');
        if (($grant['Connection']??'')!==$this->ReadPropertyString('OAuthConnectionIdent')) return [];
        return $grant;
    }

    private function writeGrant(string $refresh,string $access): void
    {
        if ($refresh==='' || $access==='') throw new RuntimeException('Missing OAuth grant.');
        $fields=['RefreshToken'=>$refresh,'AccessToken'=>$access,'Connection'=>$this->ReadPropertyString('OAuthConnectionIdent')];
        if (!SECB_SetRecordFields($this->nativeBackend(),$this->tokenRecord(),$fields,'local'))
            throw new RuntimeException('Unable to save server-local grant.');
        $saved=$this->readGrant();
        foreach ($fields as $key=>$value) if (!hash_equals($value,$saved[$key]??'')) throw new RuntimeException('Grant verification failed.');
    }

    public function MigrateMasterTokens(): void
    {
        if (!$this->ReadPropertyBoolean('IsTokenMaster') || $this->ReadPropertyBoolean('UseVaultTokens') || IPS_HasChanges($this->InstanceID))
            throw new RuntimeException('Requires an applied legacy master. Review external token consumers first.');
        $refresh=(string)GetValue($this->GetIDForIdent('RefreshToken'));
        $access=(string)GetValue($this->GetIDForIdent('AccessToken'));
        if (SECB_GetExplorerFields($this->nativeBackend(),'__LOCAL__/'.$this->tokenRecord())) throw new RuntimeException('Grant already exists.');
        $this->writeGrant($refresh,$access);
        IPS_SetProperty($this->InstanceID,'UseVaultTokens',true);
        IPS_ApplyChanges($this->InstanceID);
        if (!$this->ReadPropertyBoolean('UseVaultTokens') || !hash_equals($refresh,$this->GetMasterRefreshToken())) throw new RuntimeException('Confirm grant migration.');
        $this->SetValue('AccessToken','');
        $this->SetValue('RefreshToken','');
    }

    private static function jwtPart(string $value): string
    {
        if (!preg_match('/^[A-Za-z0-9_-]+$/D',$value)) throw new RuntimeException();
        $bytes=base64_decode(strtr($value,'-_','+/'),true);
        if ($bytes===false) throw new RuntimeException();
        return $bytes;
    }

    private function authenticatedPush(): bool
    {
        try {
            $aud=$this->ReadPropertyString('EventAudience');
            $email=$this->ReadPropertyString('EventServiceAccount');
            $auth=$_SERVER['HTTP_AUTHORIZATION']??'';
            if (($_SERVER['REQUEST_METHOD']??'')!=='POST' || $aud==='' || !str_ends_with($email,'.gserviceaccount.com')
                || !str_starts_with($auth,'Bearer ') || strlen($auth)>8192 || !function_exists('openssl_verify')) return false;
            $parts=explode('.',substr($auth,7));
            if (count($parts)!==3) return false;
            [$h,$p,$sig]=$parts;
            $header=json_decode(self::jwtPart($h),true,8,JSON_THROW_ON_ERROR);
            $claims=json_decode(self::jwtPart($p),true,12,JSON_THROW_ON_ERROR);
            if (($header['alg']??'')!=='RS256' || !is_string($header['kid']??null)
                || !in_array($claims['iss']??'',['accounts.google.com','https://accounts.google.com'],true)
                || ($claims['aud']??'')!==$aud || ($claims['email']??'')!==$email || ($claims['email_verified']??false)!==true
                || !is_int($claims['exp']??null) || $claims['exp']<=time() || !is_int($claims['iat']??null)
                || $claims['iat']>time()+60 || $claims['iat']<time()-3660) return false;
            $cache=json_decode($this->GetBuffer('PushKeys'),true);
            if (($cache['until']??0)<time()) {
                $ch=curl_init('https://www.googleapis.com/oauth2/v1/certs');
                curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>4,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2]);
                $data=curl_exec($ch);
                if (!is_string($data) || curl_getinfo($ch,CURLINFO_HTTP_CODE)!==200) return false;
                $cache=['until'=>time()+300,'keys'=>json_decode($data,true,8,JSON_THROW_ON_ERROR)];
                $this->SetBuffer('PushKeys',json_encode($cache,JSON_THROW_ON_ERROR));
            }
            $cert=$cache['keys'][$header['kid']]??null;
            return is_string($cert) && openssl_verify($h.'.'.$p,self::jwtPart($sig),$cert,OPENSSL_ALGO_SHA256)===1;
        } catch (Throwable $e) { return false; }
    }
}
