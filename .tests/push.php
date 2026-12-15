<?php
require __DIR__.'/nest-v2.php';
if (!function_exists('openssl_sign')) throw new RuntimeException('OpenSSL required for signature test');
$private=openssl_pkey_new(['private_key_type'=>OPENSSL_KEYTYPE_RSA,'private_key_bits'=>2048]);
$public=openssl_pkey_get_details($private)['key'];
$v->props['EventAudience']='https://example.invalid/hook/webhook_for_google_events_17';
$v->props['EventServiceAccount']='sender@fixture.iam.gserviceaccount.com';
$v->buf['PushKeys']=json_encode(['until'=>time()+300,'keys'=>['fixture'=>$public]]);
$base=['iss'=>'https://accounts.google.com','aud'=>$v->props['EventAudience'],'email'=>$v->props['EventServiceAccount'],
    'email_verified'=>true,'iat'=>time(),'exp'=>time()+100];
function enc($raw){return rtrim(strtr(base64_encode($raw),'+/','-_'),'=');}
function pushToken($changes,$bad=false){
    global $base,$private;
    $data=enc('{"alg":"RS256","kid":"fixture"}').'.'.enc(json_encode($changes+$base));
    openssl_sign($data,$sig,$private,OPENSSL_ALGO_SHA256);
    $_SERVER=['REQUEST_METHOD'=>'POST','HTTP_AUTHORIZATION'=>'Bearer '.$data.'.'.enc($bad?'bad':$sig)];
    return invokeNest('authenticatedPush');
}
verify(pushToken([]),'signed push');
foreach ([['aud'=>'wrong'],['email'=>'wrong'],['email_verified'=>false],['iss'=>'invalid'],['exp'=>time()-1],['iat'=>time()+500]] as $change)
    verify(!pushToken($change),'wrong claim');
verify(!pushToken([],true),'forged signature');
echo "Signed push acceptance and seven rejection checks passed.\n";
