const {chromium}=require('playwright'),fs=require('node:fs'),assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.SYSTEM_PORTAL_BROWSER||undefined,headless:true});
 try{
  for(const width of [360,800,1440]){
   const page=await browser.newPage({viewport:{width,height:930},locale:'en-US'});
   page.setDefaultTimeout(5000);
   const errors=[],sent=[];page.on('pageerror',e=>errors.push(e.message));
   const controls={mode:'COOL',modes:['HEAT','COOL','HEATCOOL','OFF'],eco:'OFF',ecoModes:['OFF','MANUAL_ECO'],fan:'OFF',cool:23.6,heat:null,revision:'mock'};
   const row={kind:'THERMOSTAT',key:'opaque',label:'Dining Room',validFor:300,status:'ONLINE',controls,values:{Temperature:23.2,Humidity:60,ThermostatHvac:'COOLING'}};
   const state={status:102,updated:Math.floor(Date.now()/1000),csrf:'test-only',rows:[row],events:[]};
   await page.route('**/*',async route=>{
    const req=route.request(),u=new URL(req.url());
    if(u.host!=='fixture.invalid'){errors.push('unexpected network');return route.abort()}
    const action=u.searchParams.get('action');
    if(action==='state')return route.fulfill({json:state});
    if(action==='thermostat'){
     assert.equal(req.method(),'POST');assert.equal(req.headers()['x-nest-csrf'],'test-only');
     const form=Object.fromEntries(new URLSearchParams(req.postData()));sent.push(form);
     controls.cool=Number(form.cool);return route.fulfill({json:{result:'confirmed'}});
    }
    return route.fulfill({contentType:'text/html',body:fs.readFileSync(__dirname+'/../NestCameraViewer/dashboard.html','utf8').replace('@@nonce@@','abc'),
     headers:{'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-abc'; connect-src 'self'"}});
   });
   await page.goto('https://fixture.invalid/hook/google_nest_17#thermostats');
   const btn=name=>page.getByRole('button',{name,exact:true});
   await btn('Apply').waitFor();
   assert(await btn('Apply').isDisabled());
   await btn('Cool + 0.5 °C').click();
   assert.equal(sent.length,0);assert(await btn('Apply').isEnabled());
   await btn('Apply').click();await page.getByText('Google confirmed the change.').waitFor();
   assert.deepEqual(sent,[{operation:'target',cool:'24.1',key:'opaque',revision:'mock'}]);
   await btn('Mode').click();await btn('Heat / Cool').click();
   assert(await btn('Apply').isEnabled());await btn('Eco').click();await btn('Eco on').click();
   await btn('Fan').click();await btn('30 min').click();
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   controls.mode='HEATCOOL';controls.heat=20;
   await btn('Refresh').click();await btn('Heat + 0.5 °C').click();await btn('Cool − 0.5 °C').click();
   assert((await page.locator('.climate small[aria-live]').innerText()).includes('20.5 °C'));
   await btn('DE').click();await btn('Übernehmen').waitFor();
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   controls.eco='MANUAL_ECO';await btn('Aktualisieren').click();
   await page.getByText(/Vor dem Ändern/).waitFor();assert.equal(await btn('Temperatur').count(),0);
   state.stale=true;await btn('Aktualisieren').click();await page.getByText(/Steuerung nicht verfügbar/).waitFor();
   assert.equal(await btn('Übernehmen').count(),0);assert.equal(sent.length,1);
   assert.deepEqual(errors,[]);await page.close();console.log('Thermostat UI passed at '+width+'px');
  }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
